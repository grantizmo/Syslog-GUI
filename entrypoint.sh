#!/bin/bash

# Create certs directory first
mkdir -p /app/certs

# Initialize database first (without sample data)
echo "Initializing database..."
python3 -c "
import os
import sqlite3
DB_PATH = os.environ.get('SQLITE_DB', '/app/data/syslog.db')
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
conn = sqlite3.connect(DB_PATH)
cursor = conn.cursor()
cursor.execute('''CREATE TABLE IF NOT EXISTS logs (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, hostname TEXT NOT NULL, facility TEXT, severity TEXT, message TEXT NOT NULL, source_ip TEXT, program TEXT)''')
cursor.execute('''CREATE TABLE IF NOT EXISTS metrics (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, metric_type TEXT NOT NULL, hostname TEXT, value REAL, unit TEXT)''')
cursor.execute('''CREATE TABLE IF NOT EXISTS host_aliases (id INTEGER PRIMARY KEY AUTOINCREMENT, source_ip TEXT UNIQUE NOT NULL, alias TEXT NOT NULL, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)''')
cursor.execute('''CREATE TABLE IF NOT EXISTS host_header_aliases (id INTEGER PRIMARY KEY AUTOINCREMENT, source_ip TEXT NOT NULL, header_host TEXT NOT NULL, alias TEXT NOT NULL, created_at DATETIME DEFAULT CURRENT_TIMESTAMP, UNIQUE(source_ip, header_host))''')
cursor.execute('''CREATE TABLE IF NOT EXISTS whitelist (id INTEGER PRIMARY KEY AUTOINCREMENT, source_ip TEXT UNIQUE NOT NULL, description TEXT, enabled INTEGER DEFAULT 1, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)''')
cursor.execute('''CREATE TABLE IF NOT EXISTS config (key TEXT PRIMARY KEY, value TEXT)''')
cursor.execute('''CREATE TABLE IF NOT EXISTS blocked_sources (source_ip TEXT PRIMARY KEY, attempts INTEGER NOT NULL DEFAULT 0, first_seen DATETIME, last_seen DATETIME, last_message TEXT)''')
cursor.execute('INSERT OR IGNORE INTO config (key, value) VALUES (?, ?)', ('whitelist_enabled', 'false'))
cursor.execute('INSERT OR IGNORE INTO config (key, value) VALUES (?, ?)', ('retention_days', '0'))
conn.commit()
conn.close()
print('Database initialized')
"

# SSL certificates are set up by app/main.py (ssl_manager.setup_ssl) in
# /app/certs. A second, unused certificate used to be generated here in
# /app/data/certs, which nothing read.

# Show Python output in `docker logs` immediately (it was block-buffered)
export PYTHONUNBUFFERED=1

# Start syslog server in background, restarting it if it ever exits
# (previously a crash left the container up but no longer receiving logs)
echo "Starting syslog server..."
(
    while true; do
        python3 app/syslog_server.py
        echo "Syslog server exited (code $?), restarting in 2 seconds..."
        sleep 2
    done
) &

sleep 1

# Start Flask app (foreground)
echo "========================================"
echo "Syslog GUI:   https://localhost:8443"
echo "Syslog Port:  514 (UDP/TCP)"
echo "========================================"
python3 app/main.py
