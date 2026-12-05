# Base image
FROM python:3.14-slim

# Metadata
# ARG so the version lives in one place and can be stamped at build time:
#   docker build --build-arg EVILWAF_VERSION=2.4.1 .
ARG EVILWAF_VERSION=2.4.1
LABEL maintainer="matrix leons"
LABEL description="EvilWAF - Transparent MITM proxy for authorized WAF testing"
LABEL version="${EVILWAF_VERSION}"
LABEL org.opencontainers.image.title="EvilWAF"
LABEL org.opencontainers.image.description="Transparent MITM proxy for authorized WAF testing"
LABEL org.opencontainers.image.version="${EVILWAF_VERSION}"
LABEL org.opencontainers.image.source="https://github.com/mkilijanek/evilwaf"
LABEL org.opencontainers.image.licenses="Apache-2.0"

# Environment
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV TERM=xterm-256color

# Install system dependencies
RUN apt-get update && apt-get install -y \
    tor \
    curl \
    git \
    gcc \
    libssl-dev \
    libffi-dev \
    build-essential \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Copy the lockfile first (layer caching)
COPY requirements.lock .

# Install Python dependencies from the lockfile, not the floating ranges in
# requirements.in, so the image matches what CI tests and pip-audit scans and
# two builds of the same commit cannot resolve different versions.
RUN pip install --upgrade pip && \
    pip install --no-cache-dir -r requirements.lock

# Copy project files
COPY . .

# Create directory for CA certificates
RUN mkdir -p /tmp/evilwaf_ca

# Tor configuration
RUN echo "ControlPort 9051" >> /etc/tor/torrc && \
    echo "CookieAuthentication 0" >> /etc/tor/torrc

# Expose proxy port
EXPOSE 8080
COPY docker-entrypoint.sh /docker-entrypoint.sh
RUN chmod +x /docker-entrypoint.sh

ENTRYPOINT ["/docker-entrypoint.sh"]