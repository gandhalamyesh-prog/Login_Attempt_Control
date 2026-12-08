#!/usr/bin/env python3
"""Demo login system with salted password hashes and temporary lockout."""

import getpass
import hashlib
import hmac
import logging
import os
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, Optional

HASH_NAME = "sha256"
PBKDF2_ITERATIONS = 300_000
SALT_BYTES = 16
HASH_BYTES = 32
MAX_ATTEMPTS = 3
LOCK_SECONDS = 5 * 60
GENERIC_FAILURE = "Login failed. Check your credentials and try again."


def configure_logging(filename: str = "login_attempts.log") -> None:
    """Log timestamp, username and result. Do not log passwords or hashes."""
    logging.basicConfig(
        filename=filename,
        level=logging.INFO,
        format="%(asctime)s | username=%(username)s | result=%(result)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        force=True,
    )


def hash_password(password: str, salt: Optional[bytes] = None):
    """Return a fresh salt and PBKDF2-HMAC password hash."""
    if salt is None:
        salt = os.urandom(SALT_BYTES)
    password_hash = hashlib.pbkdf2_hmac(
        HASH_NAME, password.encode("utf-8"), salt, PBKDF2_ITERATIONS,
        dklen=HASH_BYTES,
    )
    return salt, password_hash


@dataclass
class UserRecord:
    salt: bytes
    password_hash: bytes
    failed_attempts: int = 0
    locked_until: float = 0.0


class LoginSystem:
    def __init__(
        self,
        lock_seconds: int = LOCK_SECONDS,
        max_attempts: int = MAX_ATTEMPTS,
        clock: Callable[[], float] = time.time,
        logger: Optional[logging.Logger] = None,
    ):
        self.users: Dict[str, UserRecord] = {}
        self.lock_seconds = lock_seconds
        self.max_attempts = max_attempts
        self.clock = clock
        self.logger = logger or logging.getLogger("login_attempts")
        self._dummy_salt = os.urandom(SALT_BYTES)
        self._dummy_hash = hashlib.pbkdf2_hmac(
            HASH_NAME, b"not-a-real-password", self._dummy_salt,
            PBKDF2_ITERATIONS, dklen=HASH_BYTES,
        )

    def add_user(self, username: str, password: str) -> bool:
        """Create a user with a random salt and derived hash."""
        username = username.strip()
        if not username or not password or username in self.users:
            return False
        salt, password_hash = hash_password(password)
        self.users[username] = UserRecord(salt, password_hash)
        return True

    def _log(self, username: str, success: bool) -> None:
        self.logger.info(
            "login attempt",
            extra={"username": username, "result": "SUCCESS" if success else "FAILURE"},
        )

    def login(self, username: str, password: str):
        """Return (success, user-facing message)."""
        username = username.strip()
        record = self.users.get(username)
        now = self.clock()

        if record is None:
            # Perform a PBKDF2 calculation for unknown usernames too, reducing
            # obvious timing differences. The public error remains generic.
            candidate = hashlib.pbkdf2_hmac(
                HASH_NAME, password.encode("utf-8"), self._dummy_salt,
                PBKDF2_ITERATIONS, dklen=HASH_BYTES,
            )
            hmac.compare_digest(candidate, self._dummy_hash)
            self._log(username or "<blank>", False)
            return False, GENERIC_FAILURE

        if now < record.locked_until:
            remaining = max(1, int(record.locked_until - now + 0.999))
            self._log(username, False)
            return False, f"Account is temporarily locked. Try again in {remaining} seconds."

        # Expired lock: start a fresh attempt window.
        if record.locked_until:
            record.locked_until = 0.0
            record.failed_attempts = 0

        _, candidate_hash = hash_password(password, record.salt)
        if hmac.compare_digest(candidate_hash, record.password_hash):
            record.failed_attempts = 0
            record.locked_until = 0.0
            self._log(username, True)
            return True, "Login successful."

        record.failed_attempts += 1
        if record.failed_attempts >= self.max_attempts:
            record.locked_until = now + self.lock_seconds
            self._log(username, False)
            return False, f"Account locked for {self.lock_seconds // 60} minutes after {self.max_attempts} failed attempts."

        self._log(username, False)
        return False, GENERIC_FAILURE

    def lock_remaining(self, username: str) -> int:
        record = self.users.get(username)
        if record is None:
            return 0
        return max(0, int(record.locked_until - self.clock() + 0.999))


def run_cli():
    configure_logging()
    system = LoginSystem()
    print("===== LOGIN ATTEMPT CONTROL SYSTEM =====")
    print("Demo users are kept in memory for this session only.")
    print("Passwords are stored as salted PBKDF2-HMAC hashes, not plain text.")

    while True:
        print("\n1. Create user\n2. Login\n3. Exit")
        choice = input("Choose an option: ").strip()

        if choice == "1":
            username = input("Create username: ").strip()
            password = getpass.getpass("Create password: ")
            if system.add_user(username, password):
                print("User created successfully.")
            else:
                print("Could not create user. Choose a non-empty, unused username and password.")

        elif choice == "2":
            username = input("Username: ").strip()
            password = getpass.getpass("Password: ")
            success, message = system.login(username, password)
            print(message)
            if success:
                print(f"Welcome, {username}!")

        elif choice == "3":
            print("Goodbye.")
            break
        else:
            print("Invalid option. Choose 1, 2, or 3.")


if __name__ == "__main__":
    run_cli()
