"""Exercise the actual client TLS policy on an in-memory socket pair."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import os
import socket
import ssl
import tempfile
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from client_tls import verified_tls


class TLSChecks(unittest.TestCase):
    def setUp(self):
        self.hostname = "fixture.example.invalid"
        now = datetime.now(timezone.utc)
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, self.hostname)])
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(minutes=5))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(self.hostname)]), critical=False)
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .sign(key, hashes.SHA256()))
        self.server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        pem = serialization.Encoding.PEM
        # The disposable container's temp directory lives in memory.
        self.trust = tempfile.NamedTemporaryFile()
        self.addCleanup(self.trust.close)
        self.trust.write(cert.public_bytes(pem))
        self.trust.flush()
        with tempfile.NamedTemporaryFile() as private:
            private.write(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            private.flush()
            self.server.load_cert_chain(self.trust.name, private.name)

    def handshake(self, host):
        client, server = socket.socketpair()
        with client, server, ThreadPoolExecutor(max_workers=1) as pool:
            client.settimeout(4)
            server.settimeout(4)
            remote = pool.submit(self.server.wrap_socket, server, server_side=True)
            with verified_tls(client, host) as secured, remote.result(timeout=5) as accepted:
                self.assertEqual(secured.version(), accepted.version())
                self.assertIn(secured.version(), {"TLSv1.2", "TLSv1.3"})

    def test_trusted_certificate_for_matching_host(self):
        with patch.dict(os.environ, SSL_CERT_FILE=self.trust.name):
            self.handshake(self.hostname)

    def test_untrusted_certificate_stops_handshake(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.handshake(self.hostname)

    def test_trusted_certificate_for_different_host_is_rejected(self):
        with patch.dict(os.environ, SSL_CERT_FILE=self.trust.name):
            with self.assertRaises(ssl.SSLCertVerificationError):
                self.handshake("different.example.invalid")
