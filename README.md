# Eight Count Auth

**Alanna Thompson | aat0237 | CSCE 3550 — Project 3: Enhancing JWKS Server Security and User Management**

Eight Count Auth is a Python JWKS server backed by SQLite. Its name
comes from the eight counts used in dance.

The server generates RSA keys, stores them in a database, issues signed
JSON Web Tokens (JWTs), and publishes public keys for verification.

## Requirements

- Python 3.10 or newer
- Python packages listed in `requirements.txt`
- Port `8080` available on the local machine
- An AES key supplied through the `NOT_MY_KEY` environment variable (see **Setup and Run**)

## Setup and Run

From the project directory on Linux, install the dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
```

On `cell18-cse`, if creating the virtual environment fails because `ensurepip` is missing, use this command instead:

```bash
python3 -m pip install --user -r requirements.txt
```

Before starting the server for the first time with a new database, generate an AES key in the current terminal:

```bash
export NOT_MY_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
```

Keep this key private and save it securely outside the repository. When reopening the same database in a new terminal, set `NOT_MY_KEY` to the original value so the server can decrypt its stored keys.

Start the server:

```bash
python3 app.py
```

The server listens at `http://127.0.0.1:8080`.

## Endpoints

| Method | Endpoint | What it does |
| --- | --- | --- |
| POST | `/register` | Creates an account using a username and email. Returns a generated password and stores its Argon2id hash. |
| POST | `/auth` | Returns a signed JWT. For registered users, the server checks the supplied password first. |
| POST | `/auth?expired` | Returns an expired JWT signed with an expired key. |
| GET | `/.well-known/jwks.json` | Returns the public keys used to verify unexpired tokens. |

Registered users can send their username and password through HTTP Basic authentication or a JSON request body. An incorrect or missing password for a registered user returns HTTP 401. Unregistered usernames and requests without credentials still use the mock authentication behavior from Part 2.

The server allows up to 10 authentication requests per second across all clients. Requests over the limit return HTTP 429. Successful authentication requests are logged in SQLite.

## Database and Key Handling

The server creates `totally_not_my_privateKeys.db` in the current working directory. It uses three tables:

| Table | What it stores |
| --- | --- |
| `keys` | Each RSA key’s ID, encrypted private key, and expiration time |
| `users` | Each user’s username, email, Argon2id password hash, registration date, and last login |
| `auth_logs` | The IP address, timestamp, and user ID for each successful authentication request. Mock requests have a `NULL` user ID. |

The server encrypts each private key with AES-GCM before saving it to SQLite. It reads the AES key from the `NOT_MY_KEY` environment variable and generates a fresh nonce for each encryption. Restarting the server with the same database requires the same AES key.

At startup, the server also encrypts any plaintext private keys left over from Part 2 while preserving their IDs and expiration times. When issuing a JWT, it decrypts the selected private key and signs the token using RS256. The token’s `kid` header identifies the signing key, and the JWKS endpoint publishes its public components for verification.

## Tests and Coverage

Run the test suite from the project directory:

```bash
python3 -m pytest -q --cov=app --cov-report=term-missing
```

All 24 tests passed on `cell18-cse`, with 96% statement coverage for `app.py`. The tests use temporary databases and cover JWT verification, user registration, password checks, authentication logging, rate limiting, and encryption of existing private keys.

[View the Part 3 coverage screenshot](part3-coverage.png)

## Formatting and Linting

To check the Python files with Ruff, run these commands from the project directory:

```bash
ruff format --check app.py test_app.py
ruff check app.py test_app.py
```

The first command checks formatting. The second checks for lint issues.

## Gradebot

With `NOT_MY_KEY` set and port 8080 available, run these commands from the project directory on `cell18-cse`. Gradebot starts the server automatically.

```bash
mkdir -p grading-source
cp app.py grading-source/app.py
~/csce3550-gradebot/gradebot project-3 --dir=. --run="python3 app.py" --code-dir=grading-source
```

The Project 3 Gradebot score was **98.68%**. The server earned full credit for user registration, private key encryption, authentication logging, and the optional rate limiter. Code quality received **3.75/5**.

## Screenshots

- [Project 3 Gradebot results — 98.68%](part3-gradebot.png)
- [Test suite results — 24 tests passed, 96% coverage](part3-coverage.png)

## Project Files

- `app.py` implements the JWKS server, private key encryption, user registration, authentication logging, and rate limiting.
- `test_app.py` contains the automated tests.
- `requirements.txt` lists the Python dependencies.
- `part3-gradebot.png` shows the Project 3 Gradebot score.
- `part3-coverage.png` shows the test results and coverage percentage.
- `screenshots/` contains the earlier Project 2 screenshots.
- `.gitignore` excludes generated files, including the local SQLite database, from version control.

## Educational Scope

Eight Count Auth is a course project that runs on Flask’s development server. Registered users authenticate with their generated passwords. For compatibility with the earlier course tests, the server also issues mock tokens for unregistered usernames and requests without credentials.

The server encrypts RSA private keys with AES-GCM before storing them in SQLite. The encryption key comes from the `NOT_MY_KEY` environment variable and must be kept out of version control.
