#!/usr/bin/env python3
"""
SSL Certificate Setup - Generate ECDSA cert if not provided
"""
import os
import ssl
import subprocess
import socket

CERT_DIR = '/app/certs'
CERT_FILE = os.path.join(CERT_DIR, 'cert.pem')
KEY_FILE = os.path.join(CERT_DIR, 'key.pem')

def get_container_name():
    """Get container hostname for cert CN"""
    return socket.gethostname()

def generate_self_signed_cert():
    """Generate ECDSA self-signed certificate"""
    os.makedirs(CERT_DIR, exist_ok=True)
    
    container_name = get_container_name()
    
    print(f"Generating ECDSA self-signed certificate for: {container_name}")
    
    # Generate private key with ECDSA
    subprocess.run([
        'openssl', 'ecparam', '-genkey', '-name', 'prime256v1', 
        '-out', KEY_FILE
    ], check=True, capture_output=True)
    
    # Generate self-signed certificate
    subprocess.run([
        'openssl', 'req', '-new', '-x509', '-key', KEY_FILE,
        '-out', CERT_FILE, '-days', '365',
        '-subj', f'/CN={container_name}/O=Syslog GUI/C=US',
        '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'
    ], check=True, capture_output=True)
    
    os.chmod(KEY_FILE, 0o600)
    os.chmod(CERT_FILE, 0o644)
    
    print(f"Certificate generated: {CERT_FILE}")
    print(f"Private key generated: {KEY_FILE}")
    
    return CERT_FILE, KEY_FILE

def get_ssl_context():
    """Get SSL context with certificate"""
    env_cert = os.environ.get('SSL_CERT', '').strip()
    env_key = os.environ.get('SSL_KEY', '').strip()
    
    # Check if custom cert provided via env
    if env_cert and env_key:
        print(f"Using custom SSL certificate from environment")
        # Write env vars to files if they contain cert data
        if 'BEGIN CERTIFICATE' in env_cert:
            os.makedirs(CERT_DIR, exist_ok=True)
            with open(CERT_FILE, 'w') as f:
                f.write(env_cert)
            with open(KEY_FILE, 'w') as f:
                f.write(env_key)
            os.chmod(KEY_FILE, 0o600)
            return CERT_FILE, KEY_FILE
        else:
            # Assume paths provided
            return env_cert, env_key
    
    # Check if custom cert exists in certs volume
    custom_cert = os.path.join(CERT_DIR, 'custom.crt')
    custom_key = os.path.join(CERT_DIR, 'custom.key')
    
    if os.path.exists(custom_cert) and os.path.exists(custom_key):
        print(f"Using custom SSL certificates from /app/certs")
        return custom_cert, custom_key
    
    # Generate self-signed cert
    if not os.path.exists(CERT_FILE) or not os.path.exists(KEY_FILE):
        return generate_self_signed_cert()
    
    return CERT_FILE, KEY_FILE

if __name__ == '__main__':
    cert, key = get_ssl_context()
    print(f"CERT_PATH={cert}")
    print(f"KEY_PATH={key}")
