"""WinRM over a fixed loopback forward with TLS bound to the selected host."""
import os
import socket

from requests.adapters import HTTPAdapter
from requests.exceptions import SSLError
import winrm
from winrm.transport import Transport

from client_tls import verified_tls


class _DestinationTLS(HTTPAdapter):
    def __init__(self, endpoint, host, port):
        self.endpoint = endpoint
        self.host = host
        self.authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        super().__init__()

    def init_poolmanager(self, connections, maxsize, block=False, **kwargs):
        # The socket is local. SNI and certificate matching must use the remote identity.
        return super().init_poolmanager(connections, maxsize, block=block,
                                        server_hostname=self.host, assert_hostname=self.host, **kwargs)

    def send(self, request, **kwargs):
        if request.url != self.endpoint or not kwargs.get("verify") or kwargs.get("proxies"):
            raise SSLError("Unexpected WinRM connection settings")
        request.headers["Host"] = self.authority
        response = super().send(request, **kwargs)
        if 300 <= response.status_code < 400:
            response.close()
            raise SSLError("WinRM redirects are not supported")
        return response


class _VerifiedTransport(Transport):
    def __init__(self, endpoint, host, port, **kwargs):
        super().__init__(endpoint=endpoint, **kwargs)
        self.destination = (host, port)

    def setup_encryption(self, session):
        # pywinrm starts authentication here when message_encryption is always.
        # This hook runs again when it recreates its requests session.
        session.trust_env = False
        session.proxies.clear()
        session.verify = os.environ.get("SSL_CERT_FILE") or True
        session.mount("https://", _DestinationTLS(self.endpoint, *self.destination))
        super().setup_encryption(session)


def open_session(host, port, local_port, username, password):
    if not host or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("WinRM requires a destination identity")
    # Check before passing any credentials to the library. Every subsequent
    # request independently verifies the same host on its own TLS connection.
    with socket.create_connection(("127.0.0.1", local_port), timeout=10) as raw:
        with verified_tls(raw, host):
            pass

    endpoint = f"https://127.0.0.1:{local_port}/wsman"
    options = dict(message_encryption="always", server_cert_validation="validate",
                   send_cbt=True, proxy=None)
    client = winrm.Session(endpoint, auth=(username, password), transport="ntlm", **options)
    # Session constructs a default transport. Replace it before the
    # first request, retaining the protocol's timeout and mandatory encryption.
    client.protocol.transport = _VerifiedTransport(
        endpoint, host, port, username=username, password=password, auth_method="ntlm",
        read_timeout_sec=client.protocol.transport.read_timeout_sec, **options)
    return client
