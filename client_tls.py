"""Shared with the generated Unix client. Use the platform CA and hostname checks."""
import ssl


def verified_tls(raw, host):
    try:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx.wrap_socket(raw, server_hostname=host)
    except Exception:
        raw.close()
        raise
