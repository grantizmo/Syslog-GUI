# Syslog GUI

A military-style syslog server with web-based log viewer, real-time monitoring, and SSL/TLS support.

## Features

- **Syslog Server**: UDP/TCP port 514
- **Web Dashboard**: HTTPS on port 8443
- **Live Log View**: Real-time streaming updates
- **Host Aliases**: Assign friendly names to IPs
- **Header Aliases**: Tell apart devices that share one IP (NAT, relays) by the hostname in the syslog message header
- **IP Whitelist**: Control which sources can send logs
- **Log Maintenance**: Automatic retention (purge logs older than N days) and manual clearing (all, by age, or by source IP)
- **SSL Management**: Auto-generate ECDSA certs or use custom certificates
- **Docker Compose**: Easy deployment

## Quick Start

```bash
docker compose up -d
```

Access the web interface at `https://localhost:8443`

## Default Credentials

- **Username**: `admin`
- **Password**: `changeme`

Change via environment variables in `docker-compose.yml`.

## Configuration

Environment variables:
- `ADMIN_USERNAME` - Web login username
- `ADMIN_PASSWORD` - Web login password
- `SECRET_KEY` - Flask secret key
- `SSL_CERT` - Path or content of SSL certificate
- `SSL_KEY` - Path or content of SSL private key
- `FLASK_DEBUG` - Set to `1` for development only (auto-reload + debugger). Off by default; never enable on a reachable server

## Volumes

- `./data` - Database and runtime files
- `./certs` - SSL certificates (auto-generated if empty)

## License

MIT
