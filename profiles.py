"""Jump Relay portable configuration, version 1. No live session material."""
import base64
import os
from typing import Annotated, Literal

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

MAGIC = b"BTJR\x01"
MAX_FILE = 131072
MAX_REQUEST = 160000
FORMAT = "BTJR1."
Identifier = Annotated[str, Field(pattern=r"^[a-f0-9]{8}$")]
Label = Annotated[str, Field(min_length=1, max_length=64)]


def valid_account(value: str) -> bool:
    """Allow ordinary account names, UPNs and domain-qualified names."""
    if not isinstance(value, str) or len(value) > 128:
        return False
    if not value:
        return True
    if value.startswith("-") or value.strip() != value:
        return False
    return (any(c.isalnum() for c in value) and
            all(c.isalnum() or c in " ._+@\\-" for c in value))


def _account(value: str) -> str:
    if not valid_account(value):
        raise ValueError("Invalid account name")
    return value


AccountName = Annotated[str, Field(max_length=128), AfterValidator(_account)]


class Checked(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class Slot(Checked):
    id: Identifier
    label: Label


ProtocolName = Literal["ssh", "rdp", "winrm", "http", "https", "tcp"]
DEFAULTS = (("RDP", "rdp", 3389), ("WinRM", "winrm", 5985), ("SSH", "ssh", 22),
            ("HTTP", "http", 80), ("HTTPS", "https", 443))
MAX_SERVICES = len(DEFAULTS) + 5


class Service(Checked):
    name: str = Field(min_length=1, max_length=32, pattern=r"^[^\x00-\x1f\x7f]+$")
    proto: ProtocolName
    port: int = Field(ge=1, le=65535)


class ServiceList(Checked):
    services: list[Service] = Field(min_length=3, max_length=MAX_SERVICES)
    active: int = Field(ge=0, lt=MAX_SERVICES)

    @model_validator(mode="after")
    def check_services(self):
        names = {s.name.strip().casefold() for s in self.services}
        if (len(names) != len(self.services) or "" in names or self.active >= len(self.services)
                or any((s.name, s.proto) != default[:2]
                       for s, default in zip(self.services, DEFAULTS[:3]))):
            raise ValueError("Invalid service list")
        # BTJR1 originally reserved just the first three slots. Keep the
        # selected object through migration, even for reordered web presets.
        selected = self.services[self.active]
        custom = self.services[3:]
        ordered = self.services[:3]
        for name, proto, port in DEFAULTS[3:]:
            existing = next((s for s in custom if s.name.strip().casefold() == proto), None)
            if existing and existing.proto == proto:
                custom.remove(existing)
                existing.name = name
                ordered.append(existing)
            else:
                if existing:
                    # Preserve a legacy non-web service that used a reserved name.
                    suffix = 1
                    while f"{proto} ({suffix})" in names:
                        suffix += 1
                    existing.name = f"{name} ({suffix})"
                ordered.append(Service(name=name, proto=proto, port=port))
        if len(custom) > 5:
            raise ValueError("Too many custom services")
        self.services = ordered + custom
        self.active = self.services.index(selected)
        return self


def services_for(fwd: dict) -> ServiceList:
    """Older forwards and archives have only an active protocol and port."""
    if fwd.get("service_list"):
        return ServiceList.model_validate(fwd["service_list"])
    items = [Service(name=n, proto=p, port=v) for n, p, v in DEFAULTS]
    active = next((i for i, s in enumerate(items) if s.proto == fwd["proto"]), len(items))
    if active == len(items):
        items.append(Service(name=fwd["proto"].upper(), proto=fwd["proto"], port=fwd["target_port"]))
    else:
        items[active].port = fwd["target_port"]
    return ServiceList(services=items, active=active)


class Forward(Checked):
    id: Identifier
    slot_id: Identifier
    label: str = Field(min_length=1, max_length=261)
    target_host: str = Field(min_length=1, max_length=255, pattern=r"^[a-zA-Z0-9._:-]+$")
    target_port: int = Field(ge=1, le=65535)
    proto: ProtocolName
    service_list: ServiceList | None = None
    username: AccountName
    password: str = Field(max_length=256, repr=False)


    @model_validator(mode="after")
    def check_selected(self):
        if self.service_list:
            selected = self.service_list.services[self.service_list.active]
            if (self.proto, self.target_port) != (selected.proto, selected.port):
                raise ValueError("Selected service does not match destination")
        return self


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
                 "proto": f.proto, "username": f.username, "has_password": bool(f.password),
                 "services": [s.model_dump() for s in services_for(f.model_dump(exclude={"password"})).services]}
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
    data = FORMAT + base64.b64encode(header + encrypted).decode("ascii")
    if len(data) > MAX_FILE:
        raise ValueError("Profile too large")
    return data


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
