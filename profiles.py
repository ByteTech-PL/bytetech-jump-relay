"""Jump Relay portable configuration, version 1. No live session material."""
import base64
import os
from typing import Annotated, Literal

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from pydantic import BaseModel, ConfigDict, Field, model_validator

MAGIC = b"BTJR\x01"
MAX_FILE = 131072
MAX_REQUEST = 160000
FORMAT = "BTJR1."
Identifier = Annotated[str, Field(pattern=r"^[a-f0-9]{8}$")]
Label = Annotated[str, Field(min_length=1, max_length=64)]


class Checked(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class Slot(Checked):
    id: Identifier
    label: Label


class Forward(Checked):
    id: Identifier
    slot_id: Identifier
    label: str = Field(min_length=1, max_length=261)
    target_host: str = Field(min_length=1, max_length=255, pattern=r"^[a-zA-Z0-9._:-]+$")
    target_port: int = Field(ge=1, le=65535)
    proto: Literal["ssh", "rdp", "winrm", "http", "https", "tcp"]
    username: str = Field(max_length=128)
    password: str = Field(max_length=256, repr=False)


class Profile(Checked):
    slots: list[Slot] = Field(min_length=1, max_length=8)
    forwards: list[Forward] = Field(max_length=18)

    @model_validator(mode="after")
    def valid_links(self):
        ids = {s.id for s in self.slots}
        if (len(ids) != len(self.slots)
                or len({f.id for f in self.forwards}) != len(self.forwards)
                or any(f.slot_id not in ids for f in self.forwards)):
            raise ValueError("Invalid relationships")
        return self

    def summary(self):
        # Use a positive allowlist. Runtime passwords never go into the preview.
        return {
            "slots": [{"label": s.label, "forwards": [
                {"label": f.label, "host": f.target_host, "port": f.target_port,
                 "proto": f.proto, "has_password": bool(f.password)}
                for f in self.forwards if f.slot_id == s.id
            ]} for s in self.slots],
        }


class RequestData(Checked):
    mode: Literal["new", "unlock", ""] = ""
    passphrase: str = Field(min_length=12, max_length=256, repr=False)
    operator: str = Field(default="", max_length=1024, repr=False)
    archive: str = Field(default="", max_length=MAX_FILE, repr=False)


def _cipher(passphrase: str, salt: bytes) -> AESGCM:
    key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                    iterations=600_000).derive(passphrase.encode("utf-8"))
    return AESGCM(key)


def seal(profile: Profile, passphrase: str) -> str:
    salt, nonce = os.urandom(16), os.urandom(12)
    header = MAGIC + salt + nonce
    encrypted = _cipher(passphrase, salt).encrypt(
        nonce, profile.model_dump_json().encode("utf-8"), header
    )
    return FORMAT + base64.b64encode(header + encrypted).decode("ascii")


def unseal(archive: str, passphrase: str) -> Profile:
    if len(archive) > MAX_FILE or not archive.startswith(FORMAT):
        raise ValueError("Invalid file")
    encoded = archive[len(FORMAT):]
    raw = base64.b64decode(encoded, validate=True)
    if (not raw.startswith(MAGIC) or len(raw) < 49
            or base64.b64encode(raw).decode("ascii") != encoded):
        raise ValueError("Invalid header")
    salt, nonce = raw[5:21], raw[21:33]
    data = _cipher(passphrase, salt).decrypt(nonce, raw[33:], raw[:33])
    return Profile.model_validate_json(data)
