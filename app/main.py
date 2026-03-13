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
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', secrets.token_hex(32))

# Config
ADMIN_USERNAME = os.environ.get('ADMIN_USERNAME', 'admin')
ADMIN_PASSWORD = os.environ.get('ADMIN_PASSWORD', 'changeme')
DB_PATH = os.environ.get('SQLITE_DB', '/app/data/syslog.db')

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
    
    # Whitelist config - enabled/disabled globally
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS config (
            key TEXT PRIMARY KEY,
            value TEXT
        )
    ''')
    
    # Default: whitelist disabled (allow all)
    cursor.execute('INSERT OR IGNORE INTO config (key, value) VALUES (?, ?)', ('whitelist_enabled', 'false'))
    
    conn.commit()
    conn.close()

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
    global _host_aliases_cache
    _host_aliases_cache = {}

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

def create_charts(metrics):
    """Generate Plotly charts"""
    charts = {}
    
    # Severity pie chart
    if metrics['severity']:
        colors = {'ERROR': '#cd5c5c', 'WARNING': '#bdb76b', 'INFO': '#8fbc8f', 'DEBUG': '#87ceeb'}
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
        severities = ['ERROR', 'WARNING', 'INFO', 'DEBUG']
        severity_colors = {'ERROR': '#cd5c5c', 'WARNING': '#bdb76b', 'INFO': '#8fbc8f', 'DEBUG': '#87ceeb'}
        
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
        
        if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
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
        'error': metrics['severity'].get('ERROR', 0),
        'warning': metrics['severity'].get('WARNING', 0),
        'info': metrics['severity'].get('INFO', 0),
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
    
    logs_data = get_logs(limit=per_page, offset=(page-1)*per_page, 
                         severity=severity, hostname=hostname, search=search)
    
    # Add aliases to logs
    aliases = get_host_aliases()
    for log in logs_data:
        log['alias'] = aliases.get(log.get('source_ip'), log.get('source_ip'))
    
    if live:
        return render_template('live.html', logs=logs_data, severity=severity, 
                             hostname=hostname, search=search)
    
    return render_template('logs.html', logs=logs_data, page=page, 
                         severity=severity, hostname=hostname, search=search)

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
    
    query += " ORDER BY timestamp DESC LIMIT 50"
    
    cursor.execute(query, params)
    logs = [dict(row) for row in cursor.fetchall()]
    
    # Add aliases
    aliases = get_host_aliases()
    for log in logs:
        log['alias'] = aliases.get(log.get('source_ip'), log.get('source_ip'))
    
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
    
    conn.close()
    
    return render_template('aliases.html', used_ips=used_ips, aliases=aliases_data)

@app.route('/api/aliases', methods=['GET', 'POST', 'DELETE'])
@login_required
def api_aliases():
    """API endpoint for managing host aliases"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    if request.method == 'POST':
        data = request.get_json()
        source_ip = data.get('source_ip', '').strip()
        alias = data.get('alias', '').strip()
        
        if not source_ip or not alias:
            return jsonify({"success": False, "error": "IP and alias required"}), 400
        
        cursor.execute('''
            INSERT OR REPLACE INTO host_aliases (source_ip, alias) VALUES (?, ?)
        ''', (source_ip, alias))
        conn.commit()
        invalidate_aliases_cache()
        conn.close()
        return jsonify({"success": True, "message": f"Alias set for {source_ip}"})
    
    elif request.method == 'DELETE':
        data = request.get_json()
        source_ip = data.get('source_ip', '').strip()
        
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
    """Regenerate self-signed certificate"""
    from ssl_manager import generate_self_signed_cert
    cert_path, key_path = generate_self_signed_cert()
    if cert_path and key_path:
        return jsonify({"success": True, "message": "Certificate regenerated. Restart required."})
    return jsonify({"success": False, "error": "Failed to generate certificate"}), 500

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
    
    # Write to files
    import os
    os.makedirs('/app/certs', exist_ok=True)
    cert_path = '/app/certs/custom.crt'
    key_path = '/app/certs/custom.key'
    
    try:
        with open(cert_path, 'w') as f:
            f.write(cert_content)
        with open(key_path, 'w') as f:
            f.write(key_content)
        os.chmod(key_path, 0o600)
        
        flash('Certificate uploaded successfully. Restart required.', 'success')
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
    
    # Get blocked attempts (IP not in whitelist)
    if whitelist_enabled:
        cursor.execute('''
            SELECT source_ip, COUNT(*) as count, MAX(timestamp) as last_attempt
            FROM logs
            WHERE source_ip NOT IN (SELECT source_ip FROM whitelist WHERE enabled = 1)
            GROUP BY source_ip
            ORDER BY last_attempt DESC
            LIMIT 20
        ''')
        blocked_attempts = [dict(row) for row in cursor.fetchall()]
    else:
        blocked_attempts = []
    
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
        data = request.get_json()
        source_ip = data.get('source_ip', '').strip()
        description = data.get('description', '').strip()
        
        if not source_ip:
            return jsonify({"success": False, "error": "IP required"}), 400
        
        try:
            cursor.execute('''
                INSERT OR REPLACE INTO whitelist (source_ip, description, enabled) VALUES (?, ?, 1)
            ''', (source_ip, description))
            conn.commit()
            invalidate_whitelist_cache()
            conn.close()
            return jsonify({"success": True, "message": f"Added {source_ip}"})
        except Exception as e:
            conn.close()
            return jsonify({"success": False, "error": str(e)}), 500
    
    elif request.method == 'DELETE':
        data = request.get_json()
        source_ip = data.get('source_ip', '').strip()
        
        cursor.execute('DELETE FROM whitelist WHERE source_ip = ?', (source_ip,))
        conn.commit()
        invalidate_whitelist_cache()
        conn.close()
        return jsonify({"success": True, "message": f"Removed {source_ip}"})
    
    elif request.method == 'PATCH':
        # Toggle whitelist status
        data = request.get_json()
        enabled = data.get('enabled', False)
        
        cursor.execute('UPDATE config SET value = ? WHERE key = ?', 
                      ('true' if enabled else 'false', 'whitelist_enabled'))
        conn.commit()
        invalidate_whitelist_cache()
        conn.close()
        return jsonify({"success": True, "enabled": enabled})
    
    else:  # GET
        cursor.execute('SELECT source_ip, description, enabled FROM whitelist ORDER BY source_ip')
        whitelist = {row[0]: {"description": row[1], "enabled": row[2]} for row in cursor.fetchall()}
        conn.close()
        
        cursor.execute('SELECT value FROM config WHERE key = ?', ('whitelist_enabled',))
        row = cursor.fetchone()
        enabled = (row[0] if row else 'false').lower() == 'true'
        
        return jsonify({"enabled": enabled, "whitelist": whitelist})

@app.route('/api/ingest', methods=['POST'])
def ingest_log():
    """API endpoint to ingest syslog messages"""
    try:
        data = request.get_json()
        if not data:
            return jsonify({"success": False, "error": "No data provided"}), 400

        conn = sqlite3.connect(DB_PATH)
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
    
    app.run(host='0.0.0.0', port=8443, ssl_context=ssl_context, debug=True)
