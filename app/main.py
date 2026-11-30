"""
Syslog GUI - Military Style Log Viewer with Metrics
"""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import sqlite3
import json
import hashlib
import secrets
from datetime import datetime, timedelta
from collections import defaultdict
from functools import wraps
import subprocess
import socket

from flask import Flask, render_template, request, jsonify, redirect, url_for, flash, session
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
import plotly
import plotly.graph_objs as go
from plotly.subplots import make_subplots
import pandas as pd

# Import SSL manager
from ssl_manager import setup_ssl, get_cert_info, generate_self_signed_cert, CERT_FILE, KEY_FILE

app = Flask(__name__, template_folder='templates', static_folder='static')

# Config
ADMIN_USERNAME = os.environ.get('ADMIN_USERNAME', 'admin')
ADMIN_PASSWORD = os.environ.get('ADMIN_PASSWORD', 'changeme')
DB_PATH = os.environ.get('SQLITE_DB', '/app/data/syslog.db')

# Placeholder secrets that ship in docker-compose.yml / docs. A publicly known
# key lets anyone forge a logged-in session cookie, so treat these as unset.
_PLACEHOLDER_SECRETS = {'', 'change-me-in-production', 'changeme', 'secret'}

def load_secret_key():
    """Use SECRET_KEY if set to a real value; otherwise generate one and keep it
    in the data volume so sessions survive restarts."""
    env_key = os.environ.get('SECRET_KEY', '').strip()
    if env_key not in _PLACEHOLDER_SECRETS:
        return env_key
    key_file = os.path.join(os.path.dirname(DB_PATH), 'secret_key')
    try:
        with open(key_file) as f:
            stored = f.read().strip()
        if stored:
            return stored
    except OSError:
        pass
    new_key = secrets.token_hex(32)
    try:
        os.makedirs(os.path.dirname(key_file), exist_ok=True)
        with open(key_file, 'w') as f:
            f.write(new_key)
        os.chmod(key_file, 0o600)
    except OSError as e:
        print(f"WARNING: could not persist secret key ({e}); sessions will reset on restart")
    return new_key

app.config['SECRET_KEY'] = load_secret_key()
# Don't send the session cookie on cross-site POSTs (CSRF protection for form endpoints)
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_HTTPONLY'] = True

if ADMIN_PASSWORD == 'changeme':
    print("WARNING: ADMIN_PASSWORD is the default 'changeme' - set ADMIN_PASSWORD in docker-compose.yml")

# Setup Flask-Login
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
login_manager.login_message = 'AUTHORIZATION REQUIRED'

class User(UserMixin):
    def __init__(self, id, username):
        self.id = id
        self.username = username

@login_manager.user_loader
def load_user(user_id):
    if user_id == '1':
        return User('1', ADMIN_USERNAME)
    return None

def init_db():
    """Initialize database (no sample data)"""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            hostname TEXT NOT NULL,
            facility TEXT,
            severity TEXT,
            message TEXT NOT NULL,
            source_ip TEXT,
            program TEXT
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS metrics (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            metric_type TEXT NOT NULL,
            hostname TEXT,
            value REAL,
            unit TEXT
        )
    ''')
    
    # Host aliases table for pretty names
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS host_aliases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_ip TEXT UNIQUE NOT NULL,
            alias TEXT NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    # Header-based host aliases: identify devices that share one source IP
    # (NAT, relays, collectors) by the hostname in the syslog message header
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS host_header_aliases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_ip TEXT NOT NULL,
            header_host TEXT NOT NULL,
            alias TEXT NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(source_ip, header_host)
        )
    ''')

    # Whitelist table for allowed syslog sources
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS whitelist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_ip TEXT UNIQUE NOT NULL,
            description TEXT,
            enabled INTEGER DEFAULT 1,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Sources dropped by the whitelist (written by syslog_server.py)
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS blocked_sources (
            source_ip TEXT PRIMARY KEY,
            attempts INTEGER NOT NULL DEFAULT 0,
            first_seen DATETIME,
            last_seen DATETIME,
            last_message TEXT
        )
    ''')

    # Indexes for dashboard time ranges, retention purges and per-source queries
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON logs (timestamp)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_logs_source_ip ON logs (source_ip)')

    # Whitelist config - enabled/disabled globally
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS config (
            key TEXT PRIMARY KEY,
            value TEXT
        )
    ''')
    
    # Default: whitelist disabled (allow all)
    cursor.execute('INSERT OR IGNORE INTO config (key, value) VALUES (?, ?)', ('whitelist_enabled', 'false'))

    # Default: log retention disabled (0 = keep logs forever)
    cursor.execute('INSERT OR IGNORE INTO config (key, value) VALUES (?, ?)', ('retention_days', '0'))

    conn.commit()
    conn.close()

# ---- Log retention / clearing ----
RETENTION_CHECK_INTERVAL = 3600  # seconds between automatic purge runs
_PURGE_BATCH = 5000              # delete in batches so syslog inserts aren't blocked for long

def get_retention_days():
    """Configured retention in days (0 = keep forever)"""
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute('SELECT value FROM config WHERE key = ?', ('retention_days',)).fetchone()
    conn.close()
    try:
        return max(0, int(row[0])) if row else 0
    except (TypeError, ValueError):
        return 0

def delete_logs(older_than_days=None, source_ip=None):
    """Delete logs matching the filters. No filters = delete everything.
    Returns number of rows deleted."""
    where = []
    params = []
    if older_than_days is not None:
        cutoff = (datetime.now() - timedelta(days=older_than_days)).strftime('%Y-%m-%d %H:%M:%S')
        where.append('timestamp < ?')
        params.append(cutoff)
    if source_ip:
        where.append('source_ip = ?')
        params.append(source_ip)
    where_sql = (' WHERE ' + ' AND '.join(where)) if where else ''

    total = 0
    conn = sqlite3.connect(DB_PATH, timeout=30)
    try:
        while True:
            cur = conn.execute(
                f'DELETE FROM logs WHERE id IN (SELECT id FROM logs{where_sql} LIMIT {_PURGE_BATCH})', params)
            conn.commit()
            total += cur.rowcount
            if cur.rowcount < _PURGE_BATCH:
                break
    finally:
        conn.close()
    return total

def compact_database():
    """Reclaim disk space after large deletes"""
    conn = sqlite3.connect(DB_PATH, timeout=30)
    try:
        conn.execute('VACUUM')
    finally:
        conn.close()

def apply_retention():
    """Purge logs older than the configured retention period"""
    days = get_retention_days()
    if days <= 0:
        return 0
    deleted = delete_logs(older_than_days=days)
    if deleted:
        print(f"Retention: purged {deleted} logs older than {days} days")
    return deleted

def start_retention_worker():
    """Background thread that applies the retention policy periodically"""
    import threading
    import time

    def worker():
        while True:
            try:
                apply_retention()
            except Exception as e:
                print(f"Retention error: {e}")
            time.sleep(RETENTION_CHECK_INTERVAL)

    threading.Thread(target=worker, daemon=True, name='retention').start()

def get_log_storage_stats():
    """Log count, oldest/newest entry and database size"""
    conn = sqlite3.connect(DB_PATH)
    count, oldest, newest = conn.execute('SELECT COUNT(*), MIN(timestamp), MAX(timestamp) FROM logs').fetchone()
    by_ip = conn.execute('''
        SELECT source_ip, COUNT(*) FROM logs WHERE source_ip IS NOT NULL
        GROUP BY source_ip ORDER BY COUNT(*) DESC
    ''').fetchall()
    conn.close()
    try:
        size_bytes = os.path.getsize(DB_PATH)
    except OSError:
        size_bytes = 0
    return {
        'count': count,
        'oldest': oldest,
        'newest': newest,
        'size_mb': round(size_bytes / (1024 * 1024), 2),
        'by_ip': by_ip,
    }

# Cache for whitelist settings
_whitelist_cache = {'enabled': False, 'ips': set(), 'last_check': 0}

def get_whitelist_status():
    """Get whitelist status from cache or DB"""
    global _whitelist_cache
    now = datetime.now().timestamp()
    
    # Refresh cache every 10 seconds
    if now - _whitelist_cache['last_check'] > 10:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        cursor.execute('SELECT value FROM config WHERE key = ?', ('whitelist_enabled',))
        row = cursor.fetchone()
        _whitelist_cache['enabled'] = (row[0] if row else 'false').lower() == 'true'
        
        cursor.execute('SELECT source_ip FROM whitelist WHERE enabled = 1')
        _whitelist_cache['ips'] = {row[0] for row in cursor.fetchall()}
        
        _whitelist_cache['last_check'] = now
        conn.close()
    
    return _whitelist_cache['enabled'], _whitelist_cache['ips']

def is_ip_whitelisted(ip):
    """Check if an IP is allowed to send syslog"""
    enabled, allowed_ips = get_whitelist_status()
    
    if not enabled:
        return True  # Whitelist disabled = allow all
    
    return ip in allowed_ips

def invalidate_whitelist_cache():
    """Invalidate the whitelist cache"""
    global _whitelist_cache
    _whitelist_cache['last_check'] = 0

# Cache for host aliases
_host_aliases_cache = {}

def get_host_aliases():
    """Get all host aliases"""
    global _host_aliases_cache
    if not _host_aliases_cache:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute('SELECT source_ip, alias FROM host_aliases')
        _host_aliases_cache = {row[0]: row[1] for row in cursor.fetchall()}
        conn.close()
    return _host_aliases_cache

def get_alias_for_ip(ip):
    """Get alias for an IP, returns IP if no alias exists"""
    aliases = get_host_aliases()
    return aliases.get(ip, ip)

def invalidate_aliases_cache():
    """Invalidate the aliases cache"""
    global _host_aliases_cache, _header_aliases_cache
    _host_aliases_cache = {}
    _header_aliases_cache = None

# Cache for header-based aliases: {(source_ip, header_host_lower): alias}
_header_aliases_cache = None

def get_header_aliases():
    """Get all header-based aliases keyed by (source_ip, lowercase header hostname)"""
    global _header_aliases_cache
    if _header_aliases_cache is None:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute('SELECT source_ip, header_host, alias FROM host_header_aliases')
        _header_aliases_cache = {(row[0], row[1].lower()): row[2] for row in cursor.fetchall()}
        conn.close()
    return _header_aliases_cache

def resolve_alias(source_ip, hostname):
    """Resolve the display alias for a log entry.

    Order: header alias (source IP + message header hostname), then the
    plain IP alias, then the IP itself.
    """
    if hostname:
        header_alias = get_header_aliases().get((source_ip, hostname.lower()))
        if header_alias:
            return header_alias
    return get_host_aliases().get(source_ip, source_ip)

def apply_aliases(logs):
    """Attach the resolved alias to each log dict"""
    for log in logs:
        log['alias'] = resolve_alias(log.get('source_ip'), log.get('hostname'))
    return logs

def get_logs(limit=100, offset=0, severity=None, hostname=None, search=None):
    """Fetch logs from database"""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    query = "SELECT * FROM logs WHERE 1=1"
    params = []
    
    if severity:
        query += " AND severity = ?"
        params.append(severity)
    if hostname:
        query += " AND hostname = ?"
        params.append(hostname)
    if search:
        query += " AND (message LIKE ? OR program LIKE ? OR source_ip LIKE ?)"
        params.extend([f'%{search}%', f'%{search}%', f'%{search}%'])
    
    query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
    params.extend([limit, offset])
    
    cursor.execute(query, params)
    logs = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return logs

def get_metrics_summary(hours=24):
    """Generate metrics summary for dashboard"""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    since = datetime.now() - timedelta(hours=hours)
    
    # Severity counts
    cursor.execute("""
        SELECT severity, COUNT(*) as count 
        FROM logs 
        WHERE timestamp > ? 
        GROUP BY severity
    """, (since,))
    severity_data = {row['severity']: row['count'] for row in cursor.fetchall()}
    
    # Host activity
    cursor.execute("""
        SELECT hostname, COUNT(*) as count 
        FROM logs 
        WHERE timestamp > ? 
        GROUP BY hostname
    """, (since,))
    host_data = {row['hostname']: row['count'] for row in cursor.fetchall()}
    
    # Time series data
    cursor.execute("""
        SELECT strftime('%Y-%m-%d %H:%M', timestamp) as time, severity, COUNT(*) as count
        FROM logs
        WHERE timestamp > ?
        GROUP BY time, severity
        ORDER BY time
    """, (since,))
    time_data = defaultdict(lambda: defaultdict(int))
    for row in cursor.fetchall():
        time_data[row['time']][row['severity']] = row['count']
    
    conn.close()
    
    return {
        'severity': severity_data,
        'hosts': host_data,
        'timeline': dict(time_data)
    }

# All syslog severities, most to least severe, as stored by syslog_server.py
SEVERITIES = ['EMERG', 'ALERT', 'CRIT', 'ERROR', 'WARNING', 'NOTICE', 'INFO', 'DEBUG']
SEVERITY_COLORS = {
    'EMERG': '#ff4d4d', 'ALERT': '#ff6347', 'CRIT': '#e9573f', 'ERROR': '#cd5c5c',
    'WARNING': '#bdb76b', 'NOTICE': '#da70d6', 'INFO': '#8fbc8f', 'DEBUG': '#87ceeb',
}
ERROR_SEVERITIES = ('EMERG', 'ALERT', 'CRIT', 'ERROR')
INFO_SEVERITIES = ('NOTICE', 'INFO')

def create_charts(metrics):
    """Generate Plotly charts"""
    charts = {}

    # Severity pie chart
    if metrics['severity']:
        colors = SEVERITY_COLORS
        fig = go.Figure(data=[go.Pie(
            labels=list(metrics['severity'].keys()),
            values=list(metrics['severity'].values()),
            hole=.4,
            marker_colors=[colors.get(k, '#808080') for k in metrics['severity'].keys()]
        )])
        fig.update_layout(
            paper_bgcolor='#1a1a1a',
            plot_bgcolor='#1a1a1a',
            font_color='#d4d4d4',
            title_text='LOG SEVERITY DISTRIBUTION',
            title_font_color='#8fbc8f',
            showlegend=True,
            legend_font_color='#d4d4d4'
        )
        charts['severity'] = plotly.io.to_html(fig, full_html=False)
    
    # Host bar chart
    if metrics['hosts']:
        fig = go.Figure(data=[go.Bar(
            x=list(metrics['hosts'].keys()),
            y=list(metrics['hosts'].values()),
            marker_color='#8fbc8f'
        )])
        fig.update_layout(
            paper_bgcolor='#1a1a1a',
            plot_bgcolor='#1a1a1a',
            font_color='#d4d4d4',
            title_text='EVENTS BY HOST',
            title_font_color='#8fbc8f',
            xaxis_title='HOST',
            yaxis_title='COUNT',
            xaxis_gridcolor='#3d3d3d',
            yaxis_gridcolor='#3d3d3d'
        )
        charts['hosts'] = plotly.io.to_html(fig, full_html=False)
    
    # Timeline
    if metrics['timeline']:
        times = sorted(metrics['timeline'].keys())
        severities = SEVERITIES
        severity_colors = SEVERITY_COLORS
        
        fig = go.Figure()
        for sev in severities:
            counts = [metrics['timeline'][t].get(sev, 0) for t in times]
            if any(counts):
                fig.add_trace(go.Scatter(
                    x=times, y=counts,
                    mode='lines+markers',
                    name=sev,
                    line=dict(color=severity_colors.get(sev, '#808080'))
                ))
        
        fig.update_layout(
            paper_bgcolor='#1a1a1a',
            plot_bgcolor='#1a1a1a',
            font_color='#d4d4d4',
            title_text='EVENT TIMELINE (24H)',
            title_font_color='#8fbc8f',
            xaxis_title='TIME',
            yaxis_title='EVENTS',
            xaxis_gridcolor='#3d3d3d',
            yaxis_gridcolor='#3d3d3d',
            legend_font_color='#d4d4d4',
            hovermode='x unified'
        )
        charts['timeline'] = plotly.io.to_html(fig, full_html=False)
    
    return charts

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        
        # Constant-time comparison so response timing doesn't leak the credentials
        user_ok = secrets.compare_digest(username.encode(), ADMIN_USERNAME.encode())
        pass_ok = secrets.compare_digest(password.encode(), ADMIN_PASSWORD.encode())
        if user_ok and pass_ok:
            user = User('1', username)
            login_user(user)
            return redirect(url_for('dashboard'))
        else:
            flash('INVALID CREDENTIALS', 'error')
    
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

@app.route('/')
@login_required
def dashboard():
    metrics = get_metrics_summary()
    charts = create_charts(metrics)
    
    stats = {
        'total': sum(metrics['severity'].values()),
        'error': sum(metrics['severity'].get(s, 0) for s in ERROR_SEVERITIES),
        'warning': metrics['severity'].get('WARNING', 0),
        'info': sum(metrics['severity'].get(s, 0) for s in INFO_SEVERITIES),
        'hosts': len(metrics['hosts'])
    }
    
    return render_template('dashboard.html', charts=charts, stats=stats)

@app.route('/logs')
@login_required
def logs():
    page = request.args.get('page', 1, type=int)
    per_page = 50
    severity = request.args.get('severity', None)
    hostname = request.args.get('hostname', None)
    search = request.args.get('search', None)
    live = request.args.get('live', False)
    
    page = max(page, 1)  # page=0 or negative gave a negative OFFSET
    # Fetch one extra row to know whether a NEXT page exists
    logs_data = get_logs(limit=per_page + 1, offset=(page-1)*per_page,
                         severity=severity, hostname=hostname, search=search)
    has_next = len(logs_data) > per_page
    logs_data = logs_data[:per_page]

    # Add aliases to logs (header alias first, then IP alias)
    apply_aliases(logs_data)

    if live:
        return render_template('live.html', logs=logs_data, severity=severity, 
                             hostname=hostname, search=search)
    
    return render_template('logs.html', logs=logs_data, page=page,
                         severity=severity, hostname=hostname, search=search,
                         severities=SEVERITIES, has_next=has_next)

@app.route('/api/live-logs')
@login_required
def api_live_logs():
    """API endpoint for live log updates"""
    last_id = request.args.get('last_id', 0, type=int)
    severity = request.args.get('severity', None)
    hostname = request.args.get('hostname', None)
    search = request.args.get('search', None)
    
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    query = "SELECT * FROM logs WHERE id > ?"
    params = [last_id]
    
    if severity:
        query += " AND severity = ?"
        params.append(severity)
    if hostname:
        query += " AND hostname = ?"
        params.append(hostname)
    if search:
        query += " AND (message LIKE ? OR program LIKE ? OR source_ip LIKE ?)"
        params.extend([f'%{search}%', f'%{search}%', f'%{search}%'])
    
    # Take the OLDEST unseen rows first so a burst larger than one batch is
    # caught up over the next polls instead of being skipped (the client
    # advances last_id to the max id it received). Returned newest-first.
    query = f"SELECT * FROM ({query} ORDER BY id ASC LIMIT 200) ORDER BY id DESC"

    cursor.execute(query, params)
    logs = [dict(row) for row in cursor.fetchall()]
    
    # Add aliases (header alias first, then IP alias)
    apply_aliases(logs)

    conn.close()
    return jsonify(logs)

@app.route('/aliases')
@login_required
def aliases():
    """Host aliases management page"""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    # Get unique source IPs from logs
    cursor.execute('SELECT DISTINCT source_ip FROM logs WHERE source_ip IS NOT NULL ORDER BY source_ip')
    used_ips = [row['source_ip'] for row in cursor.fetchall()]
    
    # Get current aliases
    cursor.execute('SELECT source_ip, alias FROM host_aliases ORDER BY alias')
    aliases_data = {row['source_ip']: row['alias'] for row in cursor.fetchall()}

    # Get current header-based aliases
    cursor.execute('SELECT source_ip, header_host, alias FROM host_header_aliases ORDER BY source_ip, header_host')
    header_aliases = [dict(row) for row in cursor.fetchall()]
    header_lookup = {(h['source_ip'], h['header_host'].lower()): h['alias'] for h in header_aliases}

    # Detected source IP + header hostname pairs. IPs that report more than
    # one header hostname are flagged as shared.
    cursor.execute('''
        SELECT source_ip, hostname, COUNT(*) AS count, MAX(timestamp) AS last_seen
        FROM logs
        WHERE source_ip IS NOT NULL AND hostname IS NOT NULL AND hostname != 'unknown'
        GROUP BY source_ip, hostname
        ORDER BY source_ip, hostname
    ''')
    detected_pairs = [dict(row) for row in cursor.fetchall()]
    hosts_per_ip = defaultdict(int)
    for pair in detected_pairs:
        hosts_per_ip[pair['source_ip']] += 1
    for pair in detected_pairs:
        pair['shared'] = hosts_per_ip[pair['source_ip']] > 1
        pair['alias'] = header_lookup.get((pair['source_ip'], pair['hostname'].lower()))

    conn.close()

    return render_template('aliases.html', used_ips=used_ips, aliases=aliases_data,
                           header_aliases=header_aliases, detected_pairs=detected_pairs)

@app.route('/api/header-aliases', methods=['GET', 'POST', 'DELETE'])
@login_required
def api_header_aliases():
    """API endpoint for managing header-based aliases (source IP + header hostname)"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    if request.method == 'POST':
        data = request.get_json(silent=True) or {}
        source_ip = (data.get('source_ip') or '').strip()
        header_host = (data.get('header_host') or '').strip()
        alias = (data.get('alias') or '').strip()

        if not source_ip or not header_host or not alias:
            conn.close()
            return jsonify({"success": False, "error": "IP, header hostname and alias required"}), 400

        # Replace any existing entry for this IP + hostname (case-insensitive)
        cursor.execute('DELETE FROM host_header_aliases WHERE source_ip = ? AND LOWER(header_host) = LOWER(?)',
                       (source_ip, header_host))
        cursor.execute('INSERT INTO host_header_aliases (source_ip, header_host, alias) VALUES (?, ?, ?)',
                       (source_ip, header_host, alias))
        conn.commit()
        invalidate_aliases_cache()
        conn.close()
        return jsonify({"success": True, "message": f"Alias set for {header_host} @ {source_ip}"})

    elif request.method == 'DELETE':
        data = request.get_json(silent=True) or {}
        source_ip = (data.get('source_ip') or '').strip()
        header_host = (data.get('header_host') or '').strip()

        cursor.execute('DELETE FROM host_header_aliases WHERE source_ip = ? AND LOWER(header_host) = LOWER(?)',
                       (source_ip, header_host))
        conn.commit()
        invalidate_aliases_cache()
        conn.close()
        return jsonify({"success": True, "message": f"Alias removed for {header_host} @ {source_ip}"})

    else:  # GET
        cursor.execute('SELECT source_ip, header_host, alias FROM host_header_aliases ORDER BY source_ip, header_host')
        rows = [{"source_ip": r[0], "header_host": r[1], "alias": r[2]} for r in cursor.fetchall()]
        conn.close()
        return jsonify(rows)

@app.route('/api/aliases', methods=['GET', 'POST', 'DELETE'])
@login_required
def api_aliases():
    """API endpoint for managing host aliases"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    if request.method == 'POST':
        data = request.get_json(silent=True) or {}
        source_ip = (data.get('source_ip') or '').strip()
        alias = (data.get('alias') or '').strip()

        if not source_ip or not alias:
            conn.close()
            return jsonify({"success": False, "error": "IP and alias required"}), 400
        
        cursor.execute('''
            INSERT OR REPLACE INTO host_aliases (source_ip, alias) VALUES (?, ?)
        ''', (source_ip, alias))
        conn.commit()
        invalidate_aliases_cache()
        conn.close()
        return jsonify({"success": True, "message": f"Alias set for {source_ip}"})
    
    elif request.method == 'DELETE':
        data = request.get_json(silent=True) or {}
        source_ip = (data.get('source_ip') or '').strip()

        cursor.execute('DELETE FROM host_aliases WHERE source_ip = ?', (source_ip,))
        conn.commit()
        invalidate_aliases_cache()
        conn.close()
        return jsonify({"success": True, "message": f"Alias removed for {source_ip}"})
    
    else:  # GET
        cursor.execute('SELECT source_ip, alias FROM host_aliases ORDER BY alias')
        aliases = {row[0]: row[1] for row in cursor.fetchall()}
        conn.close()
        return jsonify(aliases)

@app.route('/maintenance')
@login_required
def maintenance():
    """Log retention and clearing page"""
    return render_template('maintenance.html',
                           stats=get_log_storage_stats(),
                           retention_days=get_retention_days(),
                           aliases=get_host_aliases())

@app.route('/api/logs/clear', methods=['POST'])
@login_required
def api_logs_clear():
    """Clear logs: all, older than N days, and/or from one source IP"""
    data = request.get_json(silent=True) or {}
    mode = data.get('mode')
    source_ip = (data.get('source_ip') or '').strip() or None

    if mode == 'all':
        older_than = None
    elif mode == 'older_than':
        try:
            older_than = int(data.get('days'))
        except (TypeError, ValueError):
            return jsonify({"success": False, "error": "Days must be a whole number"}), 400
        if older_than < 1:
            return jsonify({"success": False, "error": "Days must be 1 or more"}), 400
    elif mode == 'source':
        if not source_ip:
            return jsonify({"success": False, "error": "Source IP required"}), 400
        older_than = None
    else:
        return jsonify({"success": False, "error": "Unknown clear mode"}), 400

    deleted = delete_logs(older_than_days=older_than, source_ip=source_ip if mode == 'source' else None)

    compacted = False
    if data.get('compact'):
        try:
            compact_database()
            compacted = True
        except sqlite3.OperationalError as e:
            return jsonify({"success": True, "deleted": deleted,
                            "message": f"Deleted {deleted} logs, but compacting failed ({e}). Try again later."})

    return jsonify({"success": True, "deleted": deleted, "compacted": compacted,
                    "message": f"Deleted {deleted} logs" + (" and compacted database" if compacted else "")})

@app.route('/api/retention', methods=['GET', 'POST'])
@login_required
def api_retention():
    """Get or set automatic log retention (days, 0 = keep forever)"""
    if request.method == 'POST':
        data = request.get_json(silent=True) or {}
        try:
            days = int(data.get('days'))
        except (TypeError, ValueError):
            return jsonify({"success": False, "error": "Days must be a whole number"}), 400
        if days < 0 or days > 36500:
            return jsonify({"success": False, "error": "Days must be between 0 and 36500"}), 400

        conn = sqlite3.connect(DB_PATH)
        conn.execute('INSERT OR REPLACE INTO config (key, value) VALUES (?, ?)', ('retention_days', str(days)))
        conn.commit()
        conn.close()

        deleted = apply_retention()  # apply immediately rather than waiting for the next hourly run
        msg = 'Retention disabled (keep forever)' if days == 0 else f'Retention set to {days} days, purged {deleted} old logs'
        return jsonify({"success": True, "days": days, "deleted": deleted, "message": msg})

    return jsonify({"days": get_retention_days()})

@app.route('/ssl')
@login_required
def ssl_page():
    """SSL Certificate management page"""
    from ssl_manager import get_cert_info
    cert_info = get_cert_info()
    return render_template('ssl.html', cert_info=cert_info)

@app.route('/api/ssl/regenerate', methods=['POST'])
@login_required
def api_ssl_regenerate():
    """Regenerate self-signed certificate (form post from the SSL page)"""
    from ssl_manager import generate_self_signed_cert, custom_cert_in_use
    cert_path, key_path = generate_self_signed_cert()
    if not (cert_path and key_path):
        flash('Failed to generate certificate', 'error')
    elif custom_cert_in_use():
        flash('Self-signed certificate regenerated, but a custom certificate is installed and takes '
              'priority. Remove the custom certificate to use the self-signed one.', 'error')
    else:
        flash('Certificate regenerated. Restart the container to apply it.', 'success')
    return redirect(url_for('ssl_page'))

@app.route('/api/ssl/upload', methods=['POST'])
@login_required
def api_ssl_upload():
    """Upload custom certificate"""
    cert_content = request.form.get('cert', '').strip()
    key_content = request.form.get('key', '').strip()
    
    if not cert_content or not key_content:
        flash('Both certificate and private key required', 'error')
        return redirect(url_for('ssl_page'))
    
    # Validate cert format
    if 'BEGIN CERTIFICATE' not in cert_content:
        flash('Invalid certificate format', 'error')
        return redirect(url_for('ssl_page'))
    
    if 'BEGIN' not in key_content or 'PRIVATE KEY' not in key_content:
        flash('Invalid private key format', 'error')
        return redirect(url_for('ssl_page'))

    # Reject pairs that would stop HTTPS from starting after the restart
    from ssl_manager import validate_cert_pair, CERT_DIR, CUSTOM_CERT_FILE, CUSTOM_KEY_FILE
    error = validate_cert_pair(cert_content + '\n', key_content + '\n')
    if error:
        flash(f'Certificate not saved: {error}', 'error')
        return redirect(url_for('ssl_page'))

    # Write to files
    os.makedirs(CERT_DIR, exist_ok=True)
    cert_path = CUSTOM_CERT_FILE
    key_path = CUSTOM_KEY_FILE

    try:
        with open(cert_path, 'w') as f:
            f.write(cert_content + '\n')
        with open(key_path, 'w') as f:
            f.write(key_content + '\n')
        os.chmod(key_path, 0o600)

        flash('Certificate uploaded and verified. Restart the container to apply it.', 'success')
    except Exception as e:
        flash(f'Error saving certificate: {str(e)}', 'error')
    
    return redirect(url_for('ssl_page'))

@app.route('/api/logs')
@login_required
def api_logs():
    """API endpoint for logs"""
    limit = request.args.get('limit', 100, type=int)
    offset = request.args.get('offset', 0, type=int)
    severity = request.args.get('severity', None)
    hostname = request.args.get('hostname', None)
    search = request.args.get('search', None)
    
    logs = get_logs(limit=limit, offset=offset, severity=severity, 
                    hostname=hostname, search=search)
    return jsonify(logs)

@app.route('/api/metrics')
@login_required
def api_metrics():
    """API endpoint for metrics"""
    hours = request.args.get('hours', 24, type=int)
    metrics = get_metrics_summary(hours=hours)
    return jsonify(metrics)

@app.route('/whitelist')
@login_required
def whitelist():
    """Whitelist management page"""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    # Get whitelist status
    cursor.execute('SELECT value FROM config WHERE key = ?', ('whitelist_enabled',))
    row = cursor.fetchone()
    whitelist_enabled = (row['value'] if row else 'false').lower() == 'true'
    
    # Get whitelisted IPs
    cursor.execute('SELECT * FROM whitelist ORDER BY source_ip')
    whitelist_data = [dict(row) for row in cursor.fetchall()]
    
    # Get detected IPs from logs (for quick add)
    cursor.execute('SELECT DISTINCT source_ip FROM logs WHERE source_ip IS NOT NULL ORDER BY source_ip')
    detected_ips = [row['source_ip'] for row in cursor.fetchall()]
    
    # Sources whose messages were actually dropped by the whitelist
    # (recorded by the syslog receiver; previously this listed stored logs,
    # which were never blocked at all). Skip IPs that have since been allowed.
    cursor.execute('''
        SELECT source_ip, attempts AS count, last_seen AS last_attempt, last_message
        FROM blocked_sources
        WHERE source_ip NOT IN (SELECT source_ip FROM whitelist WHERE enabled = 1)
        ORDER BY last_seen DESC
        LIMIT 50
    ''')
    blocked_attempts = [dict(row) for row in cursor.fetchall()]
    
    conn.close()
    
    return render_template('whitelist.html', 
                          whitelist=whitelist_data,
                          whitelist_enabled=whitelist_enabled,
                          detected_ips=detected_ips,
                          blocked_attempts=blocked_attempts)

@app.route('/api/whitelist', methods=['GET', 'POST', 'DELETE', 'PATCH'])
@login_required
def api_whitelist():
    """API endpoint for managing whitelist"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    if request.method == 'POST':
        data = request.get_json(silent=True) or {}
        source_ip = (data.get('source_ip') or '').strip()
        description = (data.get('description') or '').strip()

        if not source_ip:
            conn.close()
            return jsonify({"success": False, "error": "IP required"}), 400

        try:
            # Upsert keeps the original created_at when an entry is updated
            cursor.execute('''
                INSERT INTO whitelist (source_ip, description, enabled) VALUES (?, ?, 1)
                ON CONFLICT(source_ip) DO UPDATE SET description = excluded.description, enabled = 1
            ''', (source_ip, description))
            conn.commit()
            invalidate_whitelist_cache()
            conn.close()
            return jsonify({"success": True, "message": f"Added {source_ip}"})
        except Exception as e:
            conn.close()
            return jsonify({"success": False, "error": str(e)}), 500
    
    elif request.method == 'DELETE':
        data = request.get_json(silent=True) or {}
        source_ip = (data.get('source_ip') or '').strip()

        cursor.execute('DELETE FROM whitelist WHERE source_ip = ?', (source_ip,))
        conn.commit()
        invalidate_whitelist_cache()
        conn.close()
        return jsonify({"success": True, "message": f"Removed {source_ip}"})

    elif request.method == 'PATCH':
        # Toggle whitelist status
        data = request.get_json(silent=True) or {}
        enabled = data.get('enabled') is True

        cursor.execute('INSERT OR REPLACE INTO config (key, value) VALUES (?, ?)',
                      ('whitelist_enabled', 'true' if enabled else 'false'))
        conn.commit()
        invalidate_whitelist_cache()
        conn.close()
        return jsonify({"success": True, "enabled": enabled})

    else:  # GET
        cursor.execute('SELECT source_ip, description, enabled FROM whitelist ORDER BY source_ip')
        whitelist = {row[0]: {"description": row[1], "enabled": row[2]} for row in cursor.fetchall()}

        # (previously queried after conn.close(), so every GET crashed)
        cursor.execute('SELECT value FROM config WHERE key = ?', ('whitelist_enabled',))
        row = cursor.fetchone()
        enabled = (row[0] if row else 'false').lower() == 'true'
        conn.close()

        return jsonify({"enabled": enabled, "whitelist": whitelist})

@app.route('/api/whitelist/blocked', methods=['DELETE'])
@login_required
def api_whitelist_blocked_clear():
    """Clear the list of blocked sources"""
    conn = sqlite3.connect(DB_PATH)
    conn.execute('DELETE FROM blocked_sources')
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": "Blocked list cleared"})

@app.route('/api/ingest', methods=['POST'])
def ingest_log():
    """API endpoint to ingest syslog messages"""
    try:
        data = request.get_json(silent=True)
        if not data or not isinstance(data, dict):
            return jsonify({"success": False, "error": "No data provided"}), 400

        # The whitelist applies to the machine actually connecting, not to a
        # source_ip it claims in the body (which anyone could forge)
        if not is_ip_whitelisted(request.remote_addr):
            return jsonify({"success": False, "error": "Source not whitelisted"}), 403

        conn = sqlite3.connect(DB_PATH, timeout=30)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO logs (timestamp, hostname, facility, severity, message, source_ip, program)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (
            data.get('timestamp', datetime.now()),
            data.get('hostname', 'unknown'),
            data.get('facility', 'user'),
            data.get('severity', 'INFO'),
            data.get('message', ''),
            data.get('source_ip', request.remote_addr),
            data.get('program', 'unknown')
        ))
        conn.commit()
        conn.close()

        return jsonify({"success": True, "message": "Log ingested"})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

if __name__ == '__main__':
    init_db()
    
    # Setup SSL
    from ssl_manager import setup_ssl, get_cert_info
    cert_path, key_path = setup_ssl()
    
    ssl_context = None
    if cert_path and key_path:
        ssl_context = (cert_path, key_path)
        print(f"Starting HTTPS server on port 8443")
        print(f"Certificate: {cert_path}")
    else:
        print("Starting HTTP server on port 8443 (no SSL)")

    # Debug mode exposes an interactive debugger that can run code on the
    # server, so it is opt-in for development only (FLASK_DEBUG=1)
    debug = os.environ.get('FLASK_DEBUG', '').lower() in ('1', 'true', 'yes')
    # With the debug reloader the app runs in a child process; start the
    # retention worker only there so it doesn't run twice
    if not debug or os.environ.get('WERKZEUG_RUN_MAIN') == 'true':
        start_retention_worker()

    app.run(host='0.0.0.0', port=8443, ssl_context=ssl_context, debug=debug)
