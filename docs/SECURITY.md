# Security & DevSecOps Policy: AI-IDS

## 1. Threat Model & Security Posture

As a cybersecurity defense platform, AI-IDS is engineered with strict DevSecOps and defensive safeguards:
- **Detection & Investigation First**: AI-IDS is an intrusion detection system (IDS), **not an autonomous offensive security tool**.
- **Automated Blocking Disabled by Default**: Automated firewall mutations, BGP blackholing, or host isolation are disabled by default. Remediation remains under analyst discretion to prevent self-inflicted Denial of Service (DoS) from false positives.
- **Authorized Interfaces Only**: Packet capture and Zeek log consumption must operate strictly on explicitly authorized network interfaces.

---

## 2. Authentication & Authorization (RBAC)

AI-IDS enforces role-based access control using signed JSON Web Tokens (JWT) signed with HMAC-SHA256:

| Role | Permissions |
| :--- | :--- |
| **Viewer** | View dashboards, real-time telemetry, model metrics |
| **Analyst** | Triage alerts, record investigation notes, update alert status |
| **Admin** | Switch active AI models, trigger benchmarks, control replay engine, manage users |

Administrative endpoints (`POST /api/v1/models/{id}/activate`) are protected by FastAPI dependency injection verifying the `admin` role claim.

---

## 3. Data Protection & Secrets Management

- **No Hardcoded Secrets**: Secrets, database passwords, and JWT signing keys are loaded from environment variables (`.env`).
- **Input Sanitization**: Pydantic models validate all incoming requests, enforcing string length limits and numeric bounds to prevent buffer overflows or injection.
- **SQL Injection Prevention**: Database interactions utilize SQLAlchemy 2.0 parameterized queries and ORM mappings. Direct string interpolation into SQL queries is prohibited.
- **CORS Restrictions**: Origin whitelisting prevents unauthorized cross-origin requests from external browser origins.

---

## 4. Audit Logging

All administrative interventions, model switches, and alert triage actions are recorded in the `audit_logs` table:
```json
{
  "timestamp": "2026-10-10T15:52:10Z",
  "username": "admin",
  "action": "ACTIVATE_MODEL",
  "resource_type": "AIModel",
  "resource_id": "autoencoder",
  "details": { "switched_to": "autoencoder" }
}
```
