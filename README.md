
# AccessGuard

A local Flask web application demonstrating common web application security controls and DevOps practices.

## 1. Project Features

- User registration and login
- Password hashing
- Role-Based Access Control (RBAC)
- CSRF protection
- Login rate limiting
- Encrypted private notes
- User-specific data access
- Server-side input validation
- Parameterized SQL queries
- Security headers and safe error handling

## 2. Technologies Used

- Python and Flask
- Jinja and SQLite
- Flask-WTF and Flask-Limiter
- Cryptography (Fernet)
- pytest
- Git and GitHub
- GitHub Actions
- Docker
- Kubernetes

## 3. Requirements

- Python 3.10 or newer
- pip
- Docker Desktop
- kubectl

## 4. Installation

Install the dependencies:

```bash
python -m pip install -r requirements.txt
```

Create your local `.env` file using `.env.example` and configure the required environment variables.

Run the application:

```bash
python app.py
```

Open `http://127.0.0.1:5000`.

## 5. Testing

Run the automated tests:

```bash
python -m pytest -v
```

## 6. Git and GitHub

The project uses Git and GitHub for version control and collaboration.

Changes are developed on branches and submitted through pull requests for review before merging into `main`.

## 7. GitHub Actions

GitHub Actions runs the automated tests when code is pushed or a pull request is created.

The workflow installs the dependencies and executes pytest. The Flask secret key is stored in GitHub repository secrets.

## 8. Docker

Build the image:

```bash
docker build -t myapp:v1 .
```

Run the container:

```bash
docker run -p 5000:5000 --env-file .env myapp:v1
```

Open `http://127.0.0.1:5000`.

Check that the image does not contain `.env`:

```bash
docker run --rm myapp:v1 ls -a
```

## 9. Kubernetes

Create the Kubernetes secret from your local environment file:

```bash
kubectl create secret generic accessguard-secrets --from-env-file=.env
```

Apply the deployment and service:

```bash
kubectl apply -f deployment.yaml
kubectl apply -f service.yaml
```

Check the Pods:

```bash
kubectl get pods
```

Check the Service:

```bash
kubectl get services
```

Access the application:

```bash
kubectl port-forward service/accessguard-service 8080:5000
```

Open `http://127.0.0.1:8080`.

## 10. Repository

GitHub: https://github.com/inana827/AccessGuard
