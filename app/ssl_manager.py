#!/usr/bin/env python3
"""
SSL Certificate Manager - Handle certificate generation and info
"""
import os
import subprocess
import socket

CERT_DIR = '/app/certs'
CERT_FILE = os.path.join(CERT_DIR, 'cert.pem')
KEY_FILE = os.path.join(CERT_DIR, 'key.pem')

def get_container_name():
    """Get container hostname for cert CN"""
    return socket.gethostname()

def generate_self_signed_cert():
    """Generate ECDSA self-signed certificate based on container name"""
    os.makedirs(CERT_DIR, exist_ok=True)
    
    container_name = get_container_name()
    
    print(f"Generating ECDSA self-signed certificate for: {container_name}")
    
    # Generate private key with ECDSA
    result = subprocess.run([
        'openssl', 'ecparam', '-genkey', '-name', 'prime256v1', 
        '-out', KEY_FILE
    ], capture_output=True, text=True)
    
    if result.returncode != 0:
        print(f"Key generation error: {result.stderr}")
        return None, None
    
    # Generate self-signed certificate
    result = subprocess.run([
        'openssl', 'req', '-new', '-x509', '-key', KEY_FILE,
        '-out', CERT_FILE, '-days', '365',
        '-subj', f'/CN={container_name}/O=Syslog GUI/C=US',
        '-addext', f'subjectAltName=DNS:localhost,DNS:{container_name},IP:127.0.0.1'
    ], capture_output=True, text=True)
    
    if result.returncode != 0:
        print(f"Cert generation error: {result.stderr}")
        return None, None
    
    os.chmod(KEY_FILE, 0o600)
    os.chmod(CERT_FILE, 0o644)
    
    print(f"Certificate generated successfully")
    return CERT_FILE, KEY_FILE

CUSTOM_CERT_FILE = os.path.join(CERT_DIR, 'custom.crt')
CUSTOM_KEY_FILE = os.path.join(CERT_DIR, 'custom.key')

def get_active_cert_paths():
    """The cert/key the server uses, in the same priority order as setup_ssl(),
    without generating or writing anything."""
    env_cert = os.environ.get('SSL_CERT', '').strip()
    env_key = os.environ.get('SSL_KEY', '').strip()
    if env_cert and env_key and 'BEGIN CERTIFICATE' not in env_cert \
            and os.path.exists(env_cert) and os.path.exists(env_key):
        return env_cert, env_key
    if os.path.exists(CUSTOM_CERT_FILE) and os.path.exists(CUSTOM_KEY_FILE):
        return CUSTOM_CERT_FILE, CUSTOM_KEY_FILE
    return CERT_FILE, KEY_FILE

def custom_cert_in_use():
    """True if an uploaded/mounted custom cert overrides the self-signed one"""
    return get_active_cert_paths()[0] != CERT_FILE

def validate_cert_pair(cert_pem, key_pem):
    """Check that a PEM certificate and private key parse and belong together.
    Returns None if valid, otherwise an error message. Prevents saving a pair
    that would stop HTTPS from starting on the next restart."""
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        cert_path = os.path.join(tmp, 'cert.pem')
        key_path = os.path.join(tmp, 'key.pem')
        with open(cert_path, 'w') as f:
            f.write(cert_pem)
        with open(key_path, 'w') as f:
            f.write(key_pem)
        os.chmod(key_path, 0o600)

        cert_pub = subprocess.run(['openssl', 'x509', '-in', cert_path, '-noout', '-pubkey'],
                                  capture_output=True, text=True)
        if cert_pub.returncode != 0:
            return 'Certificate could not be read - is it a valid PEM certificate?'
        key_pub = subprocess.run(['openssl', 'pkey', '-in', key_path, '-pubout'],
                                 capture_output=True, text=True)
        if key_pub.returncode != 0:
            return 'Private key could not be read - is it a valid, unencrypted PEM key?'
        if cert_pub.stdout.strip() != key_pub.stdout.strip():
            return 'Private key does not match the certificate'
    return None

def get_cert_info():
    """Get information about the certificate the server is actually using"""
    active_cert, active_key = get_active_cert_paths()
    info = {
        'exists': False,
        'container_name': get_container_name(),
        'cert_path': active_cert,
        'key_path': active_key,
        'custom_in_use': active_cert != CERT_FILE,
        'subject': None,
        'issuer': None,
        'not_before': None,
        'not_after': None,
        'serial': None,
        'fingerprint': None,
        'type': 'Unknown',
        'is_self_signed': False
    }
    
    if not os.path.exists(active_cert):
        return info

    info['exists'] = True

    # Get certificate details
    result = subprocess.run([
        'openssl', 'x509', '-in', active_cert, '-noout', '-text'
    ], capture_output=True, text=True)
    
    if result.returncode == 0:
        output = result.stdout
        
        # Extract subject
        for line in output.split('\n'):
            if 'Subject:' in line:
                info['subject'] = line.split('Subject:')[1].strip()
            if 'Issuer:' in line:
                info['issuer'] = line.split('Issuer:')[1].strip()
            if 'Not Before:' in line:
                info['not_before'] = line.split('Not Before:')[1].strip()
            if 'Not After :' in line:
                info['not_after'] = line.split('Not After :')[1].strip()
            if 'Serial Number:' in line:
                info['serial'] = line.split('Serial Number:')[1].strip()
        
        # Check if self-signed
        if info['subject'] == info['issuer']:
            info['is_self_signed'] = True
            info['type'] = 'Self-Signed ECDSA'
        else:
            info['type'] = 'Custom Certificate'
    
    # Get fingerprint
    result = subprocess.run([
        'openssl', 'x509', '-in', active_cert, '-noout', '-fingerprint', '-sha256'
    ], capture_output=True, text=True)
    
    if result.returncode == 0:
        info['fingerprint'] = result.stdout.split('=')[1].strip() if '=' in result.stdout else result.stdout.strip()
    
    return info

def setup_ssl():
    """Setup SSL - generate cert if needed"""
    # Check for custom cert from env
    env_cert = os.environ.get('SSL_CERT', '').strip()
    env_key = os.environ.get('SSL_KEY', '').strip()
    
    if env_cert and env_key:
        # Check if env contains cert content or paths
        if 'BEGIN CERTIFICATE' in env_cert:
            # Write cert content to files
            os.makedirs(CERT_DIR, exist_ok=True)
            with open(CERT_FILE, 'w') as f:
                f.write(env_cert)
            with open(KEY_FILE, 'w') as f:
                f.write(env_key)
            os.chmod(KEY_FILE, 0o600)
            print("Using custom SSL certificate from environment")
            return CERT_FILE, KEY_FILE
        elif os.path.exists(env_cert) and os.path.exists(env_key):
            # Paths provided
            return env_cert, env_key
    
    # Check for custom cert in certs directory
    custom_cert = CUSTOM_CERT_FILE
    custom_key = CUSTOM_KEY_FILE

    if os.path.exists(custom_cert) and os.path.exists(custom_key):
        print("Using custom SSL certificates from /app/certs")
        return custom_cert, custom_key
    
    # Generate self-signed cert if doesn't exist
    if not os.path.exists(CERT_FILE) or not os.path.exists(KEY_FILE):
        return generate_self_signed_cert()

    # The self-signed cert is valid for 365 days and was never renewed;
    # regenerate it on startup once it has expired
    expired = subprocess.run(['openssl', 'x509', '-in', CERT_FILE, '-noout', '-checkend', '0'],
                             capture_output=True, text=True)
    if expired.returncode != 0:
        print("Self-signed certificate expired or unreadable - regenerating")
        return generate_self_signed_cert()
    
    return CERT_FILE, KEY_FILE

if __name__ == '__main__':
    cert, key = setup_ssl()
    if cert and key:
        print(f"CERT_PATH={cert}")
        print(f"KEY_PATH={key}")
