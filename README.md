# AccessGuard

A local Flask web application demonstrating common web application security controls.

## 1. Project Features

- User registration and login.
- Password hashing.
- Role-Based Access Control (RBAC).
- Cross-Site Request Forgery (CSRF) protection.
- Login rate limiting.
- Encrypted private notes.
- User-specific data access.
- Server-side input validation.
- Parameterized SQL queries.
- Security headers and safe error handling.

## 2. Technologies Used

- Python
- Flask
- Jinja
- SQLite
- Flask-WTF
- Flask-Limiter
- Cryptography (Fernet)
- pytest

## 3. Requirements

- Python 3.10 or newer.
- pip package manager.

## 4. Installation

Open a terminal inside the AccessGuard project folder and install the required packages:

```bash
python -m pip install -r requirements.txt
```

## 5. Environment Configuration

Create a copy of `.env.example` and name it `.env`.

Generate a secret key:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Generate a Fernet encryption key:

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Add the generated values to `.env`.

Configure the security settings:

```env
RBAC_ENABLED=true
CSRF_ENABLED=true
RATE_LIMIT_ENABLED=true
```

Do not share or submit your real `.env` file.

## 6. Running the Application

Start the application:

```bash
python app.py
```

Open the following address in your browser:

```text
http://127.0.0.1:5000
```

Register a normal user account or log in using the configured administrator credentials.

## 7. Running Security Tests

Run the automated test suite:

```bash
python -m pytest -v
```

The project test suite contains eight tests covering registration, password hashing, input validation, RBAC, CSRF, rate limiting, and private note encryption and isolation.

## 8. Security Demonstrations

The following configuration settings allow the three additional security concepts to be tested:

| Setting | Security concept |
|---|---|
| `RBAC_ENABLED` | Role-Based Access Control |
| `CSRF_ENABLED` | CSRF Protection |
| `RATE_LIMIT_ENABLED` | Login Rate Limiting |

Keep all three settings set to `true` during normal application use.

## 9. Project Structure

```text
AccessGuard/
├── app.py
├── database.py
├── requirements.txt
├── .env.example
├── README.md
├── docs/
│   └── threat_model.md
├── templates/
│   ├── base.html
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   ├── admin.html
│   └── error.html
└── tests/
    └── test_security.py
```

## 10. Scope and Limitations

AccessGuard is an educational prototype designed for localhost testing with fictional data. It is not intended for production deployment. Production use would require additional security configuration and infrastructure.