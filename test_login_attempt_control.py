"""Automated tests for Login Attempt Control System."""

import logging
import unittest

from login_attempt_control import GENERIC_FAILURE, LoginSystem


class FakeClock:
    def __init__(self):
        self.now = 1_700_000_000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class LoginSystemTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.logger = logging.getLogger("test_login_attempts")
        self.logger.addHandler(logging.NullHandler())
        self.system = LoginSystem(
            lock_seconds=300,
            max_attempts=3,
            clock=self.clock,
            logger=self.logger,
        )
        self.assertTrue(self.system.add_user("demo_user", "Correct-Pass-123"))

    def test_three_wrong_attempts_lock_account(self):
        for _ in range(2):
            success, _ = self.system.login("demo_user", "wrong-password")
            self.assertFalse(success)

        success, message = self.system.login("demo_user", "wrong-password")
        self.assertFalse(success)
        self.assertIn("locked for 5 minutes", message)
        self.assertEqual(self.system.lock_remaining("demo_user"), 300)

    def test_correct_password_refused_during_lock(self):
        for _ in range(3):
            self.system.login("demo_user", "wrong-password")

        success, message = self.system.login("demo_user", "Correct-Pass-123")
        self.assertFalse(success)
        self.assertIn("temporarily locked", message)

    def test_login_works_after_lock_expires(self):
        for _ in range(3):
            self.system.login("demo_user", "wrong-password")

        self.clock.advance(301)
        success, message = self.system.login("demo_user", "Correct-Pass-123")
        self.assertTrue(success)
        self.assertEqual(message, "Login successful.")

    def test_success_resets_failed_attempt_counter(self):
        self.system.login("demo_user", "wrong-password")
        success, _ = self.system.login("demo_user", "Correct-Pass-123")
        self.assertTrue(success)
        self.assertEqual(self.system.users["demo_user"].failed_attempts, 0)

    def test_unknown_user_and_wrong_password_same_message(self):
        _, wrong_password_message = self.system.login("demo_user", "incorrect")
        _, unknown_user_message = self.system.login("not_a_user", "incorrect")
        self.assertEqual(unknown_user_message, GENERIC_FAILURE)
        self.assertEqual(wrong_password_message, GENERIC_FAILURE)

    def test_password_is_not_stored_as_plain_text(self):
        record = self.system.users["demo_user"]
        self.assertNotEqual(record.password_hash, b"Correct-Pass-123")
        self.assertEqual(len(record.salt), 16)
        self.assertEqual(len(record.password_hash), 32)


if __name__ == "__main__":
    unittest.main(verbosity=2)
