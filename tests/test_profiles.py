"""Run in the image with python -m unittest discover -s tests."""
import json
import secrets
import unittest

from cryptography.exceptions import InvalidTag
from pydantic import ValidationError

from profiles import Forward, Profile, Slot, seal, unseal


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.key = secrets.token_urlsafe(24)
        self.slot = Slot(id="1234abcd", label="Biuro")
        self.rule = Forward(
            id="abcd1234", slot_id=self.slot.id, label="Demo", target_host="test.invalid",
            target_port=443, proto="https", username="test", password=secrets.token_urlsafe(24),
        )
        self.profile = Profile(slots=[self.slot], forwards=[self.rule])

    def test_roundtrip(self):
        data = seal(self.profile, self.key)
        self.assertNotEqual(data, seal(self.profile, self.key))
        self.assertEqual(self.profile, unseal(data, self.key))
        self.assertNotIn(self.rule.password, data)
        self.assertNotIn(self.rule.password, json.dumps(self.profile.summary()))
        self.assertNotIn(self.rule.username + "@", data)

    def test_reject_modified_archives(self):
        data = seal(self.profile, self.key)
        with self.assertRaises(InvalidTag):
            unseal(data, secrets.token_urlsafe(24))
        for bad in [data[:-8], data[:60] + ("A" if data[60] != "A" else "B") + data[61:],
                    data.replace("BTJR1", "BTJR2"), "{}", "BTJR1.***"]:
            with self.assertRaises((InvalidTag, ValueError)):
                unseal(bad, self.key)

    def test_schema(self):
        for slot in [{"token": "forbidden"}, {"private_key": "forbidden"}, {"label": ""}]:
            with self.assertRaises(ValidationError):
                Slot.model_validate({**self.slot.model_dump(), **slot})
        for rule in [{"target_port": 0}, {"target_port": 65536}, {"target_host": "invalid host"},
                     {"proto": "invalid"}, {"slot_id": "22222222"}, {"file": "forbidden"}]:
            with self.assertRaises(ValidationError):
                Profile(slots=[self.slot], forwards=[{**self.rule.model_dump(), **rule}])
        for slots, forwards in [
            ([], []), ([self.slot] * 2, []), ([self.slot] * 9, []),
            ([self.slot], [self.rule] * 2), ([self.slot], [self.rule] * 19),
        ]:
            with self.assertRaises(ValidationError):
                Profile(slots=slots, forwards=forwards)
