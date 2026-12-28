"""Operator-approved SSH server identities, independent of temporary listener ports."""
import hmac
import re

import paramiko


class UntrustedHost(paramiko.SSHException):
    """The host identity is missing or different from the one the operator approved."""


def valid(value: str) -> bool:
    # Canonical OpenSSH SHA-256 fingerprint, 32 bytes in unpadded base64.
    return bool(re.fullmatch(r"SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]", value))


class PinnedHost(paramiko.MissingHostKeyPolicy):
    """Use a fresh client without a shared known_hosts entry for loopback."""

    def __init__(self, expected: str):
        if not valid(expected):
            raise UntrustedHost()
        self.expected = expected

    def missing_host_key(self, client, hostname, key):
        if not hmac.compare_digest(self.expected, key.fingerprint):
            raise UntrustedHost()


def current(forward: dict) -> str:
    if forward["proto"] != "ssh":
        return ""
    return forward.get("ssh_pins", {}).get(str(forward["target_port"]), "")


def updated(forward: dict, slot: str, host: str, selected, new_pin: str | None) -> dict:
    # Trust is local to this forward. Drop removed services and never copy
    # a key to another slot, host, port or portable profile.
    same_host = (slot, host) == (forward["slot_id"], forward["target_host"])
    ports = {str(s.port) for s in selected.services if s.proto == "ssh"}
    existing = forward.get("ssh_pins", {}) if same_host else {}
    result = {k: v for k, v in existing.items() if k in ports}
    if new_pin is None:
        return result

    active = selected.services[selected.active]
    if (not same_host or forward["proto"] != "ssh" or active.proto != "ssh"
            or active.port != forward["target_port"]):
        raise ValueError("Save the new destination before changing trust")
    if new_pin:
        if not valid(new_pin):
            raise ValueError("Expected an OpenSSH SHA256 fingerprint")
        result[str(active.port)] = new_pin
    else:
        result.pop(str(active.port), None)
    return result
