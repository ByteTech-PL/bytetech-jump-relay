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

import requests
import winrm_trust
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

    def test_winrm_does_not_construct_session_before_trust(self):
        client, server = socket.socketpair()
        with client, server, ThreadPoolExecutor(max_workers=1) as pool, \
                patch("winrm_trust.socket.create_connection", return_value=client), \
                patch("winrm_trust.winrm.Session") as factory:
            client.settimeout(4)
            server.settimeout(4)
            remote = pool.submit(self.server.wrap_socket, server, server_side=True)
            with self.assertRaises(ssl.SSLCertVerificationError):
                winrm_trust.open_session(self.hostname, 5986, 14032, "fixture", "")
            factory.assert_not_called()
            with self.assertRaises(ssl.SSLError):
                remote.result(timeout=5)

    def test_winrm_reestablishes_policy_before_each_authentication(self):
        with patch("winrm_trust.socket.create_connection"), patch("winrm_trust.verified_tls"):
            client = winrm_trust.open_session(self.hostname, 5986, 14032, "fixture", "")
        transport = client.protocol.transport
        self.assertEqual(transport.auth_method, "ntlm")
        self.assertEqual(transport.message_encryption, "always")
        self.assertTrue(transport.send_cbt)
        sessions = []

        def initial_check(session):
            self.assertFalse(session.trust_env)
            self.assertFalse(session.proxies)
            self.assertTrue(session.verify)
            self.assertIsInstance(session.get_adapter(transport.endpoint), winrm_trust._DestinationTLS)
            sessions.append(session)

        with patch.object(winrm_trust.Transport, "setup_encryption", side_effect=initial_check):
            for _ in range(2):
                transport.build_session()
                transport.close_session()
        self.assertEqual(len(sessions), 2)
        self.assertIsNot(sessions[0], sessions[1])

    def check_winrm_certificate(self, hostname, status=200):
        endpoint = "https://127.0.0.1:14032/wsman"
        adapter = winrm_trust._DestinationTLS(endpoint, hostname, 5986)

        def reply(server):
            with self.server.wrap_socket(server, server_side=True) as tls:
                data = tls.recv(8192)
                self.assertIn(b"Host: fixture.example.invalid:5986", data)
                self.assertNotIn(b"Authorization:", data)
                response = f"HTTP/1.1 {status} Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                tls.sendall(response.encode("ascii"))

        client, server = socket.socketpair()
        with client, server, ThreadPoolExecutor(max_workers=1) as pool, requests.Session() as session:
            client.settimeout(4)
            server.settimeout(4)
            session.trust_env = False
            session.mount("https://", adapter)
            remote = pool.submit(reply, server)
            with patch("urllib3.util.connection.create_connection", return_value=client):
                res = session.get(endpoint, verify=self.trust.name, timeout=4)
            remote.result(timeout=5)
            return res.status_code

    def test_winrm_checks_hostname_on_the_actual_request(self):
        self.assertEqual(self.check_winrm_certificate(self.hostname), 200)
        with self.assertRaises(requests.exceptions.SSLError):
            self.check_winrm_certificate("other.example.invalid")
        with self.assertRaises(requests.exceptions.SSLError):
            self.check_winrm_certificate(self.hostname, 302)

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
