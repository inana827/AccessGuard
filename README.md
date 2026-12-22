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
- Security headers (including CSP) and safe error handling.
- Change password, delete note, and admin user deletion.
- `/healthz` endpoint for health checks.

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

`tests/test_security.py` contains nine tests for the core security controls. `tests/test_features.py` covers the password change, note deletion, user deletion, rate limiting, headers and health check.

## 8. Security Demonstrations

The following configuration settings allow the three additional security concepts to be tested:

| Setting | Security concept |
|---|---|
| `RBAC_ENABLED` | Role-Based Access Control |
| `CSRF_ENABLED` | CSRF Protection |
| `RATE_LIMIT_ENABLED` | Login Rate Limiting |

Keep all three settings set to `true` during normal application use.

## Docker and Kubernetes

```bash
docker build -t accessguard:v2 .
docker run --env-file .env -p 5000:5000 accessguard:v2
kubectl create secret generic accessguard-secrets --from-env-file=.env
kubectl apply -f deployment.yaml -f service.yaml
kubectl port-forward service/accessguard-service 5000:5000
```

Load `accessguard:v2` into your cluster first (for example `minikube image load accessguard:v2`). Data is lost when the pod is replaced.

## Configuration notes

- The admin account is created only if `ADMIN_PASSWORD` is set. Change the example value.
- Without `SECRET_KEY`, a random one is used and sessions end on restart.
- Set `SESSION_COOKIE_SECURE=true` when serving over HTTPS.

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
│   ├── password.html
│   └── error.html
├── static/
│   └── style.css
└── tests/
    ├── test_security.py
    ├── test_features.py
```

## 10. Scope and Limitations

SQLite and in-memory rate limiting mean the app runs as one replica with one worker. Changing a password does not sign out other sessions.

AccessGuard is an educational prototype designed for localhost testing with fictional data. It is not intended for production deployment. Production use would require additional security configuration and infrastructure.