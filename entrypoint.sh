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
cursor.execute('INSERT OR IGNORE INTO config (key, value) VALUES (?, ?)', ('whitelist_enabled', 'false'))
cursor.execute('INSERT OR IGNORE INTO config (key, value) VALUES (?, ?)', ('retention_days', '0'))
conn.commit()
conn.close()
print('Database initialized')
"

# Generate SSL certificate if needed
echo "Setting up SSL certificates..."
python3 -c "
import os
import subprocess
import socket

CERT_DIR = '/app/data/certs'
CERT_FILE = os.path.join(CERT_DIR, 'cert.pem')
KEY_FILE = os.path.join(CERT_DIR, 'key.pem')

os.makedirs(CERT_DIR, exist_ok=True)

container_name = socket.gethostname()

if not os.path.exists(CERT_FILE) or not os.path.exists(KEY_FILE):
    print(f'Generating ECDSA self-signed certificate for: {container_name}')
    
    result = subprocess.run([
        'openssl', 'ecparam', '-genkey', '-name', 'prime256v1', 
        '-out', KEY_FILE
    ], capture_output=True, text=True)
    
    if result.returncode != 0:
        print(f'Key generation error: {result.stderr}')
        exit(1)
    
    result = subprocess.run([
        'openssl', 'req', '-new', '-x509', '-key', KEY_FILE,
        '-out', CERT_FILE, '-days', '365',
        '-subj', f'/CN={container_name}/O=Syslog GUI/C=US',
        '-addext', f'subjectAltName=DNS:localhost,DNS:{container_name},IP:127.0.0.1'
    ], capture_output=True, text=True)
    
    if result.returncode != 0:
        print(f'Cert generation error: {result.stderr}')
        exit(1)
    
    os.chmod(KEY_FILE, 0o600)
    os.chmod(CERT_FILE, 0o644)
    print('Certificate generated successfully')
else:
    print('Using existing certificate')
"

# Start syslog server in background
echo "Starting syslog server..."
python3 app/syslog_server.py &

sleep 1

# Start Flask app (foreground)
echo "========================================"
echo "Syslog GUI:   https://localhost:8443"
echo "Syslog Port:  514 (UDP/TCP)"
echo "========================================"
python3 app/main.py
