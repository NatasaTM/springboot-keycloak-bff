# Spring Boot + Keycloak BFF (Backend-for-Frontend)

This repository demonstrates a **Spring Boot 3** Backend-for-Frontend (BFF) secured with **Keycloak** (OIDC).  
It exposes protected API routes that validate JWT tokens issued by Keycloak and enforce **role-based access control**.

- 🔐 JWT validation against Keycloak issuer
- 👥 Role-based endpoints (`USER` and `ADMIN`)
- 🚧 Public vs protected API routes
- 🤝 Designed to pair with the [Next.js + NextAuth frontend](https://github.com/<your-username>/nextauth-keycloak-demo)

---

## Table of contents

- [Overview](#overview)
- [Tech stack](#tech-stack)
- [Project structure](#project-structure)
- [Environment variables](#environment-variables)
- [Getting started](#getting-started)
- [Keycloak setup](#keycloak-setup)
- [API endpoints](#api-endpoints)
- [Deployment notes](#deployment-notes)
- [Useful links](#useful-links)
- [License](#license)

---

## Overview

This BFF sits between your frontend and downstream services.  
Tokens are **validated server-side** against Keycloak. Role-based claims are read from `realm_access.roles`.

Example flow:
1. User logs in with Keycloak through the frontend.
2. Frontend calls BFF routes (`/api/me`, `/api/admin/only`, etc.).
3. BFF validates the token and either allows or denies access.

---

## Tech stack

- **Java 21**
- **Spring Boot** 3.x
- **Spring Security** (OAuth2 Resource Server)
- **Maven** build system

---

## Project structure

```text
src/
  main/
    java/com/natasatm/authdemo/
      api/
        AdminController.java    # ADMIN role protected endpoints
        MeController.java       # User info + public ping endpoint
      config/
        JwtRolesConfig.java     # JWT role extraction configuration
        SecurityConfig.java     # Security and CORS configuration
      AuthDemoApiApplication.java # Main Spring Boot application
    resources/
      application.yml           # Application configuration
```

---

## Environment variables

Before running, configure:

```bash
# Issuer URL of your Keycloak realm
KC_ISSUER_URI=http://localhost:8080/realms/demo

# Allowed CORS origins (e.g. your frontend)
ALLOWED_ORIGINS=http://localhost:3000
```

---

## Getting started

Clone and build the project:

```bash
git clone https://github.com/<your-username>/springboot-keycloak-bff.git
cd springboot-keycloak-bff

# Run the application (default port 8082)
mvn spring-boot:run
```

The API will be available at http://localhost:8082.

---

## Keycloak setup

1. **Run Keycloak (Docker):**

```bash
docker run -p 8080:8080 \
  -e KEYCLOAK_ADMIN=admin \
  -e KEYCLOAK_ADMIN_PASSWORD=admin \
  quay.io/keycloak/keycloak:24.0.2 start-dev
```

2. **Create realm** → `demo`

3. **Create roles:** `USER`, `ADMIN`

4. **Create user** (e.g. `demo@demo.test`)
    - Set password (non-temporary)
    - Assign role(s)

5. **Create client** for your frontend (e.g. `next-app`):
    - **Standard flow:** ON
    - **PKCE:** ON (S256)
    - **Direct access grants:** OFF
    - **Redirect URIs:**
      ```
      http://localhost:3000/*
      ```
    - **Web origins:**
      ```
      http://localhost:3000
      ```

---

## API endpoints

- `GET /api/public/ping` → No auth required, returns `{"status": "ok"}`
- `GET /api/me` → Requires a valid JWT, returns user info and roles
- `GET /api/admin/only` → Requires a valid JWT with `ADMIN` role, returns `"ok - admin"`

**Example response for `/api/me`:**

```json
{
  "sub": "f12c3d45-6789-0123-4567-89abcdef0123",
  "email": "demo@demo.test",
  "preferred_username": "demo@demo.test",
  "issuedAt": "2024-01-15T10:30:00Z",
  "expiresAt": "2024-01-15T11:30:00Z",
  "roles": ["USER", "ADMIN"]
}
```

---

## Deployment notes

- Run Keycloak in a secure environment (TLS, external DB).
- Make sure `KC_ISSUER_URI` points to your public Keycloak realm.
- Align `ALLOWED_ORIGINS` with your deployed frontend URL.
- When running on cloud (Render, Railway, etc.), set environment variables in the service dashboard.

---

## Useful links

- [Spring Boot docs](https://spring.io/projects/spring-boot)
- [Spring Security (OAuth2 Resource Server)](https://docs.spring.io/spring-security/reference/servlet/oauth2/resource-server/index.html)
- [Keycloak docs](https://www.keycloak.org/documentation)
- **Companion frontend (Next.js):** https://github.com/NatasaTM/nextauth-keycloak-demo
- **Health check endpoints:** Available at `/actuator/health` and `/actuator/info`

---

## License

MIT © 2025 Natasa Todorov Markovic 
Feel free to fork and adapt.