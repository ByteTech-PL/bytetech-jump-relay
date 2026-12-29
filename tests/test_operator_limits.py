"""Deterministic, local checks of the operator verification policy."""
import unittest
from unittest.mock import Mock

from fastapi import HTTPException

from operator_limits import OperatorLimits


class LimitTests(unittest.TestCase):
    def setUp(self):
        self.now = 0.0
        self.limits = OperatorLimits(client_limit=2, global_limit=5, clock=lambda: self.now)

    def verify_wait(self, key, expected, verifier):
        with self.assertRaises(HTTPException) as exc:
            self.limits.verify(key, verifier)
        self.assertEqual(exc.exception.status_code, 429)
        self.assertEqual(exc.exception.headers["Retry-After"], str(expected))
        self.assertEqual(exc.exception.headers["Cache-Control"], "no-store")

    def test_client_delay_and_success_reset(self):
        self.assertFalse(self.limits.verify("one", lambda: False))
        self.verify_wait("one", 2, lambda: False)
        blocked = Mock(return_value=True)
        self.now = 1.5
        self.verify_wait("one", 1, blocked)
        blocked.assert_not_called()
        self.assertTrue(self.limits.verify("other", lambda: True))
        self.now = 2.0
        self.verify_wait("one", 4, lambda: False)
        self.now = 6.0
        self.assertTrue(self.limits.verify("one", lambda: True))
        self.assertFalse(self.limits.verify("one", lambda: False))

    def test_shared_budget_blocks_and_expires(self):
        self.limits = OperatorLimits(client_limit=5, global_limit=2, clock=lambda: self.now)
        self.assertFalse(self.limits.verify("one", lambda: False))
        self.verify_wait("two", 2, lambda: False)
        callback = Mock(return_value=True)
        self.verify_wait("three", 2, callback)
        callback.assert_not_called()
        self.now = 2.0
        self.assertTrue(self.limits.verify("three", callback))
        self.now = 305.0
        self.assertFalse(self.limits.verify("two", lambda: False))
        self.assertEqual(len(self.limits._clients), 1)
