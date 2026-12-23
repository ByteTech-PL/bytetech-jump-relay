FROM alpine:3.21

RUN apk add --no-cache openssh-server bash python3 ca-certificates curl \
  && adduser -D -s /sbin/nologin relay \
  && sed -i 's/^relay:!/relay:*/' /etc/shadow \
  && mkdir -p /home/relay/.ssh /run/sshd /run/relay /srv/www \
  && chown -R relay:relay /home/relay/.ssh \
  && chmod 700 /home/relay/.ssh \
  && curl -fsSL "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64" -o /usr/local/bin/cloudflared \
  && chmod +x /usr/local/bin/cloudflared

COPY sshd_config /usr/local/etc/sshd_config
COPY ws_bridge.py /usr/local/bin/ws_bridge.py
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY www /srv/www

RUN sed -i 's/\r$//' /usr/local/etc/sshd_config /usr/local/bin/ws_bridge.py /usr/local/bin/entrypoint.sh /srv/www/ps_template.ps1 /srv/www/index.html \
  && chmod 644 /usr/local/etc/sshd_config /srv/www/index.html /srv/www/ps_template.ps1 \
  && chmod +x /usr/local/bin/ws_bridge.py /usr/local/bin/entrypoint.sh

EXPOSE 1080 13389 15985 12222 2080 23389 25985 22222 3080 33389 35985 32222

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
