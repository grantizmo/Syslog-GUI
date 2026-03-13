#!/usr/bin/env python3
"""
Syslog Forwarder - Reads rsyslog JSON output and inserts into SQLite
"""
import os
import json
import sqlite3
import time
from datetime import datetime

DB_PATH = os.environ.get('SQLITE_DB', '/app/data/syslog.db')
SYSLOG_JSON = '/var/log/syslog.json'

def parse_severity(severity_str):
    """Parse syslog severity string"""
    severity_map = {
        'emerg': 'ERROR', 'alert': 'ERROR', 'crit': 'ERROR', 'err': 'ERROR',
        'warning': 'WARNING', 'notice': 'INFO', 'info': 'INFO', 'debug': 'DEBUG'
    }
    return severity_map.get(severity_str.lower(), 'INFO')

def insert_log(data):
    """Insert log entry into database"""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        timestamp = data.get('timestamp')
        if not timestamp:
            timestamp = datetime.now().isoformat()
        
        cursor.execute('''
            INSERT INTO logs (timestamp, hostname, facility, severity, message, source_ip, program)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (
            timestamp,
            data.get('hostname', 'unknown'),
            data.get('facility', 'user'),
            parse_severity(data.get('severity', 'INFO')),
            data.get('message', ''),
            data.get('source_ip', '127.0.0.1'),
            data.get('program', 'unknown')
        ))
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        print(f"Error inserting log: {e}")
        return False

def tail_json_log():
    """Tail the rsyslog JSON file and insert into database"""
    # Wait for file to exist
    while not os.path.exists(SYSLOG_JSON):
        time.sleep(1)
    
    print(f"Forwarding logs from {SYSLOG_JSON} to database...")
    
    with open(SYSLOG_JSON, 'r') as f:
        # Go to end of file
        f.seek(0, 2)
        
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.1)
                continue
            
            line = line.strip()
            if not line:
                continue
            
            try:
                data = json.loads(line)
                insert_log(data)
            except json.JSONDecodeError:
                print(f"Invalid JSON: {line[:100]}")
            except Exception as e:
                print(f"Error processing log: {e}")

if __name__ == '__main__':
    # Wait for database to exist
    while not os.path.exists(DB_PATH):
        time.sleep(1)
    
    print("Syslog forwarder starting...")
    tail_json_log()
