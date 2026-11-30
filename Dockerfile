FROM python:3.11-slim

WORKDIR /app

# Use HTTPS package mirrors (plain HTTP is blocked on many networks)
RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources \
    && apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    sqlite3 \
    libsqlite3-dev \
    openssl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/
COPY entrypoint.sh .
RUN chmod +x entrypoint.sh

RUN mkdir -p /app/data /var/log

EXPOSE 8443 514/udp 514/tcp

ENTRYPOINT ["./entrypoint.sh"]
