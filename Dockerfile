FROM python:3.12-slim

ARG TARGETARCH=amd64

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-server \
        curl \
        iproute2 \
        net-tools \
        procps \
        ca-certificates \
    && rm -f /etc/ssh/ssh_host_*_key* \
    && rm -rf /var/lib/apt/lists/*

# Install cloudflared for target architecture (amd64 / arm64)
RUN ARCH="${TARGETARCH:-amd64}" \
    && curl -fsSL "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-${ARCH}" \
        -o /usr/local/bin/cloudflared \
    && chmod +x /usr/local/bin/cloudflared \
    && cloudflared --version

RUN pip install --no-cache-dir \
        fastapi \
        "uvicorn[standard]" \
        websockets \
        itsdangerous \
        "cryptography>=46" \
        "paramiko>=3.2" \
        "pywinrm>=0.5.0,<0.6" \
        "requests>=2.32.4,<3" \
        httpx

RUN useradd -m -s /bin/sh relay \
    && usermod -p '*' relay \
    && mkdir -p /home/relay/.ssh /run/sshd /run/relay /data /app/static \
    && touch /home/relay/.ssh/authorized_keys \
    && chmod 700 /home/relay/.ssh \
    && chmod 600 /home/relay/.ssh/authorized_keys \
    && chown -R relay:relay /home/relay/.ssh

WORKDIR /app

COPY sshd_config /usr/local/etc/sshd_config
COPY app.py profiles.py host_trust.py websites.py client_tls.py request_limits.py operator_limits.py winrm_trust.py windows_status.ps1 /app/
COPY static /app/static
RUN mkdir -p /app/static/vendor \
    && curl -fsSL "https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/lib/xterm.min.js" -o /app/static/vendor/xterm.min.js \
    && curl -fsSL "https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/css/xterm.css" -o /app/static/vendor/xterm.css \
    && curl -fsSL "https://cdn.jsdelivr.net/npm/@xterm/addon-fit@0.10.0/lib/addon-fit.min.js" -o /app/static/vendor/addon-fit.min.js
COPY entrypoint.sh /usr/local/bin/entrypoint.sh

# Validate the configuration with temporary host keys. The entrypoint generates per-container keys.
RUN sed -i 's/\r$//' /usr/local/bin/entrypoint.sh /usr/local/etc/sshd_config \
    && chmod +x /usr/local/bin/entrypoint.sh \
    && ssh-keygen -A \
    && ( /usr/sbin/sshd -t -f /usr/local/etc/sshd_config 2>/dev/null \
         || ( sed -i '/^PerSourcePenalties /d' /usr/local/etc/sshd_config \
              && /usr/sbin/sshd -t -f /usr/local/etc/sshd_config ) ) \
    && rm -f /etc/ssh/ssh_host_*_key*

EXPOSE 8080 14000-14049

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
