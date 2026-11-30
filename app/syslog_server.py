#!/usr/bin/env python3
"""
Simple Syslog Server - Receives syslog messages and writes to SQLite
"""
import socketserver
import socket
import sqlite3
import os
import re
import time
from datetime import datetime
import threading

DB_PATH = os.environ.get('SQLITE_DB', '/app/data/syslog.db')
DB_TIMEOUT = 30          # seconds to wait if the DB is busy (e.g. during compaction) instead of dropping logs
WHITELIST_REFRESH = 5    # seconds between re-reading whitelist settings set in the web UI

def init_db():
    """Initialize database"""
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
    # Tables the whitelist check reads/writes (also created by the web app)
    cursor.execute('''CREATE TABLE IF NOT EXISTS whitelist (id INTEGER PRIMARY KEY AUTOINCREMENT, source_ip TEXT UNIQUE NOT NULL, description TEXT, enabled INTEGER DEFAULT 1, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)''')
    cursor.execute('''CREATE TABLE IF NOT EXISTS config (key TEXT PRIMARY KEY, value TEXT)''')
    cursor.execute('''CREATE TABLE IF NOT EXISTS blocked_sources (source_ip TEXT PRIMARY KEY, attempts INTEGER NOT NULL DEFAULT 0, first_seen DATETIME, last_seen DATETIME, last_message TEXT)''')
    conn.commit()
    conn.close()
    print(f"Database initialized at {DB_PATH}")

# ---- Whitelist enforcement ----
_whitelist_lock = threading.Lock()
_whitelist = {'enabled': False, 'ips': set(), 'checked': 0.0}

def whitelist_allows(ip):
    """True if the whitelist is off, or ip is an enabled whitelist entry.
    Settings are cached and re-read every WHITELIST_REFRESH seconds."""
    now = time.monotonic()
    with _whitelist_lock:
        if now - _whitelist['checked'] > WHITELIST_REFRESH:
            try:
                conn = sqlite3.connect(DB_PATH, timeout=DB_TIMEOUT)
                row = conn.execute("SELECT value FROM config WHERE key = 'whitelist_enabled'").fetchone()
                ips = {r[0] for r in conn.execute('SELECT source_ip FROM whitelist WHERE enabled = 1')}
                conn.close()
                _whitelist['enabled'] = bool(row) and (row[0] or '').lower() == 'true'
                _whitelist['ips'] = ips
            except sqlite3.Error as e:
                # Keep the previous settings rather than silently opening up
                print(f"Whitelist read error (keeping previous settings): {e}")
            _whitelist['checked'] = now
        return (not _whitelist['enabled']) or ip in _whitelist['ips']

def record_blocked(ip, message):
    """Count a message dropped by the whitelist, for the Whitelist page"""
    now = datetime.now()
    try:
        conn = sqlite3.connect(DB_PATH, timeout=DB_TIMEOUT)
        conn.execute('''
            INSERT INTO blocked_sources (source_ip, attempts, first_seen, last_seen, last_message)
            VALUES (?, 1, ?, ?, ?)
            ON CONFLICT(source_ip) DO UPDATE SET
                attempts = attempts + 1, last_seen = excluded.last_seen, last_message = excluded.last_message
        ''', (ip, now, now, message[:500]))
        conn.commit()
        conn.close()
    except sqlite3.Error as e:
        print(f"Error recording blocked source {ip}: {e}")

class SyslogHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request[0].strip()
        client_ip = self.client_address[0]

        try:
            message = data.decode('utf-8', errors='replace')
            self.accept(message, client_ip)
        except Exception as e:
            print(f"Error handling syslog: {e}")

    def accept(self, message, source_ip):
        """Store the message if the whitelist allows its sender, else record the block"""
        if whitelist_allows(source_ip):
            self.parse_and_store(message, source_ip)
        else:
            record_blocked(source_ip, message)

    def parse_and_store(self, message, source_ip):
        """Parse RFC 3164 syslog message and store in DB"""
        # RFC 3164 format: <PRI>TIMESTAMP HOSTNAME PROGRAM[PID]: MESSAGE
        # PRI = FACILITY * 8 + SEVERITY
        
        facility = 'user'
        severity = 'INFO'
        hostname = 'unknown'
        program = 'unknown'
        msg = message
        
        # Try to parse PRI
        pri_match = re.match(r'<(\d+)>(.+)', message, re.DOTALL)  # DOTALL: keep multi-line messages
        if pri_match:
            pri = int(pri_match.group(1))
            facility_num = pri // 8
            severity_num = pri % 8
            
            # RFC 5424 facility codes 0-23 ("clock" at 15 was missing, which
            # shifted every localN by one and dropped local7)
            facilities = ['kern', 'user', 'mail', 'daemon', 'auth', 'syslog', 'lpr', 'news',
                         'uucp', 'cron', 'authpriv', 'ftp', 'ntp', 'audit', 'alert', 'clock',
                         'local0', 'local1', 'local2', 'local3', 'local4', 'local5', 'local6', 'local7']
            severities = ['EMERG', 'ALERT', 'CRIT', 'ERROR', 'WARNING', 'NOTICE', 'INFO', 'DEBUG']
            
            facility = facilities[facility_num] if facility_num < len(facilities) else 'user'
            severity = severities[severity_num] if severity_num < len(severities) else 'INFO'
            
            msg = pri_match.group(2).strip()
        
        # RFC 5424: VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG
        rfc5424_match = re.match(
            r'^1\s+(\d{4}-\d{2}-\d{2}T\S+|-)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(-|(?:\[(?:[^\]\\]|\\.)*\])+)\s?(.*)$',
            msg, re.DOTALL)
        if rfc5424_match:
            if rfc5424_match.group(2) != '-':
                hostname = rfc5424_match.group(2)
            if rfc5424_match.group(3) != '-':
                program = rfc5424_match.group(3)
            msg = rfc5424_match.group(7).lstrip('﻿') or msg
        else:
            # RFC 3164: strip the leading timestamp ("Nov 29 10:00:00" or ISO 8601)
            # so the header hostname can be identified
            msg = re.sub(r'^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+', '', msg)

            # Parse hostname and program from message
            # Typical format: "hostname program: message" or "hostname program[pid]: message"
            msg_match = re.match(r'^(\S+)\s+(\S+)(?:\[\d+\])?\s*:\s*(.+)$', msg, re.DOTALL)
            if msg_match:
                hostname = msg_match.group(1)
                program = msg_match.group(2)
                msg = msg_match.group(3)
            else:
                # Try just hostname: message
                msg_match = re.match(r'^(\S+)\s*:\s*(.+)$', msg, re.DOTALL)
                if msg_match:
                    hostname = msg_match.group(1)
                    msg = msg_match.group(2)
        
        # Store in database
        try:
            conn = sqlite3.connect(DB_PATH, timeout=DB_TIMEOUT)
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO logs (timestamp, hostname, facility, severity, message, source_ip, program)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (datetime.now(), hostname, facility, severity, msg, source_ip, program))
            conn.commit()
            conn.close()
            print(f"[{severity}] {hostname}/{program}: {msg[:60]}...")
        except Exception as e:
            print(f"Database error: {e}")

class SyslogTCPHandler(socketserver.StreamRequestHandler):
    """TCP syslog: a connection carries many messages, framed either by
    octet counting ("<len> <msg>", RFC 6587) or by newlines."""
    MAX_MSG = 65536

    # Same whitelist check and parser as UDP
    accept = SyslogHandler.accept
    parse_and_store = SyslogHandler.parse_and_store

    def handle(self):
        client_ip = self.client_address[0]
        try:
            while True:
                first = self.rfile.peek(1)[:1]
                if not first:
                    break  # connection closed

                if first.isdigit():
                    # Octet counting: digits, a space, then exactly that many bytes
                    header = b''
                    while True:
                        c = self.rfile.read(1)
                        if not c:
                            return
                        if c == b' ':
                            break
                        if not c.isdigit() or len(header) >= 6:
                            print(f"Malformed TCP syslog frame from {client_ip}, closing")
                            return
                        header += c
                    length = int(header)
                    if length > self.MAX_MSG:
                        print(f"Oversized TCP syslog frame from {client_ip}, closing")
                        return
                    frame = self.rfile.read(length)
                else:
                    # Non-transparent framing: one message per line
                    frame = self.rfile.readline(self.MAX_MSG)

                message = frame.decode('utf-8', errors='replace').strip()
                if message:
                    self.accept(message, client_ip)
        except (ConnectionError, OSError):
            pass
        except Exception as e:
            print(f"Error handling TCP syslog: {e}")

class ThreadedUDPServer(socketserver.ThreadingMixIn, socketserver.UDPServer):
    daemon_threads = True
    max_packet_size = 65535  # default 8192 silently truncated longer messages

class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True  # must be set before bind, i.e. on the class

def start_servers():
    """Start UDP and TCP syslog servers"""
    init_db()
    
    # UDP server
    udp_server = ThreadedUDPServer(('0.0.0.0', 514), SyslogHandler)
    udp_thread = threading.Thread(target=udp_server.serve_forever)
    udp_thread.daemon = True
    udp_thread.start()
    print("Syslog UDP server started on port 514")
    
    # TCP server
    tcp_server = ThreadedTCPServer(('0.0.0.0', 514), SyslogTCPHandler)
    tcp_thread = threading.Thread(target=tcp_server.serve_forever)
    tcp_thread.daemon = True
    tcp_thread.start()
    print("Syslog TCP server started on port 514")
    
    # Keep main thread alive
    try:
        while True:
            threading.Event().wait(1)
    except KeyboardInterrupt:
        print("Shutting down syslog servers...")
        udp_server.shutdown()
        tcp_server.shutdown()

if __name__ == '__main__':
    start_servers()
