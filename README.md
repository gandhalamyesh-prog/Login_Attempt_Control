# Login Attempt Control System

A Python demonstration of account lockout after repeated incorrect passwords. Passwords are stored only as salted PBKDF2-HMAC hashes. The program uses `hmac.compare_digest` for hash comparison and logs login attempts without recording passwords.

## Files

- `login_attempt_control.py` — interactive login application.
- `test_login_attempt_control.py` — automated tests for lockout and password handling.

## Rules

- Password hashes use `hashlib.pbkdf2_hmac` with SHA-256, a random 16-byte salt and 300,000 iterations.
- Hashes are compared with `hmac.compare_digest`.
- Three incorrect passwords lock the account for five minutes.
- While locked, even the correct password is refused. The message shows the remaining lock time in seconds.
- A successful login resets the failed-attempt counter.
- Unknown usernames and incorrect passwords use the same generic core error message: `Login failed. Check your credentials and try again.`
- Every attempt is logged with timestamp, username and success/failure in `login_attempts.log`. Passwords and hashes are never logged.

## Requirements

- Python 3.8 or later
- No third-party packages required

## How to run

Open a terminal in this folder and run:

```bash
python login_attempt_control.py
```

Choose `1` to create a demo user, then choose `2` to log in. User records are held in memory for the current program session only; create the demo user again after restarting the program. The log file is generated in the same folder when the program runs.

## Test results

Run the automated tests:

```bash
python -m unittest -v test_login_attempt_control.py
```

The tests use a controllable test clock so the five-minute lock can be checked without waiting five real minutes.

| Test | Expected result |
|---|---|
| Three incorrect passwords | Account becomes locked |
| Correct password during lock | Login refused; remaining time shown |
| Correct password after lock expires | Login succeeds |
| Successful login after an earlier failure | Failed-attempt counter resets |
| Unknown username vs wrong password | Same generic core error |
| Password storage | Random salt and derived hash; no plain-text password |

The test suite verifies that the lock expires after the configured duration by advancing the test clock beyond 300 seconds.

## Example manual test

1. Run the program and create a user, for example `demo_user`.
2. Select Login and enter an incorrect password three times.
3. The third failure locks the account for five minutes.
4. Try the correct password during the lock; it is refused and the remaining lock time is shown.
5. For a quick end-to-end test, use the automated tests, which simulate the passage of five minutes.

## Important notes and limitations

- This is a learning example. User accounts and lockout state are in memory, so they reset when the program exits. The log file persists.
- A production system should store user records and lockout state in a secure database, use HTTPS, apply rate limits, and consider recovery and monitoring controls.
- Do not commit real user data or the generated `login_attempts.log` file to a public repository.
