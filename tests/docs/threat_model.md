# AccessGuard Threat Model

## 1. Application Overview

AccessGuard is a local Flask web application for managing user accounts and access permissions. It provides registration, login, personal dashboards, private notes, and an administrator dashboard.

The application uses Python, Flask, SQLite, and Jinja templates. It is designed for localhost testing and uses fictional user data.

## 2. Data Flow and Trust Boundaries

### Main Data Flow

1. A user sends registration or login information through a web browser.
2. Flask receives and validates the request.
3. The application checks credentials against the SQLite database.
4. Passwords are stored as hashes, not plaintext.
5. Authenticated users access their personal dashboard.
6. Private notes are encrypted before being stored in SQLite.
7. Administrators can access the user-management page according to their role.

### Trust Boundaries

- **Browser boundary:** User input is untrusted.
- **Application boundary:** Flask validates requests and enforces authentication and authorization.
- **Database boundary:** SQLite stores account information and encrypted private notes.
- **Configuration boundary:** Environment variables contain application secrets and security settings.

## 3. STRIDE Threat Analysis

Threat	Likelihood	Impact	Risk Score	Treatment
Spoofing	Medium (2)	High (3)	6	Mitigate
Tampering	Medium (2)	High (3)	6	Mitigate
Repudiation	Medium (2)	Medium (2)	4	Mitigate
Information Disclosure	Medium (2)	High (3)	6	Mitigate
Denial of Service	Medium (2)	Medium (2)	4	Mitigate
Elevation of Privilege	Medium (2)	High (3)	6	Mitigate

Risk score = Likelihood × Impact. Low = 1, Medium = 2, and High = 3.

## 4. Security Controls

- Passwords are stored using secure password hashing.
- Usernames and passwords are validated on the server.
- SQL queries use parameterized statements.
- CSRF protection verifies form submissions.
- RBAC restricts administrator functions.
- Login rate limiting restricts repeated attempts.
- Private notes are encrypted using Fernet.
- Sessions use HttpOnly and SameSite cookie settings.
- Generic error pages avoid exposing internal application details.
- Security-related events are logged without recording passwords.
- User-specific queries prevent users from accessing other users' notes.

- A Content Security Policy limits the page to its own resources.
- Changing a password requires the current one and is rate limited.
- Deleting users is restricted to administrators, even when RBAC is disabled for demonstration.

## 5. Scope and Limitations

AccessGuard is a small educational prototype running locally. It does not use real user information or provide production-level hosting. Its purpose is to demonstrate common web application security threats and practical defensive controls.