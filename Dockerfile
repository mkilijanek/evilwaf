# Base image
FROM python:3.15-slim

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
RUN apt-get update && apt-get upgrade -y && apt-get install -y \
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
RUN pip install --no-cache-dir pip==26.3 && \
    pip install --no-cache-dir --require-hashes -r requirements.lock

# Copy project files
COPY . .

# Unprivileged runtime user. The proxy listens on 8080 and needs no capability.
# It joins the tor group so it can read Tor's control cookie.
RUN useradd --system --create-home --uid 10001 --shell /usr/sbin/nologin evilwaf && \
    usermod -aG debian-tor evilwaf && \
    mkdir -p /tmp/evilwaf_ca /app/output && \
    chown -R evilwaf:evilwaf /app /tmp/evilwaf_ca

# Tor control access: loopback listener only, authenticated with the control
# cookie (group-readable for the debian-tor group), never anonymous.
RUN printf '%s\n' \
      'ControlPort 127.0.0.1:9051' \
      'CookieAuthentication 1' \
      'CookieAuthFileGroupReadable 1' \
    >> /etc/tor/torrc

# Expose proxy port
EXPOSE 8080
COPY docker-entrypoint.sh /docker-entrypoint.sh
RUN chmod +x /docker-entrypoint.sh

USER evilwaf

ENTRYPOINT ["/docker-entrypoint.sh"]