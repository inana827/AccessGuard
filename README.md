# AccessGuard

A local Flask web application demonstrating common web application security controls and DevOps practices.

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

- Python and Flask
- Jinja
- SQLite
- Flask-WTF
- Flask-Limiter
- Cryptography (Fernet)
- pytest
- Git and GitHub
- GitHub Actions
- Docker
- Kubernetes

## 3. Requirements

- Python 3.10 or newer.
- pip package manager.
- Docker Desktop.
- kubectl (for Kubernetes deployment).

## 4. Installation

Install the required packages:

```bash
python -m pip install -r requirements.txt