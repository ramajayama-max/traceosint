# Security policy

- Use only for lawful, authorized investigations.
- Built-in checks are passive and low-volume.
- Username checks contact only public GitHub, GitLab and Reddit profile URLs.
- Email checks validate syntax only; no account enumeration or mailbox probing.
- Private, loopback, link-local, multicast and reserved IP ranges are rejected.
- Do not upload secrets, credentials, private messages or personal data without lawful basis and authorization.
- Configure API credentials only as server-side environment variables.
- Treat every result as a lead until independently corroborated.

## Before public multi-user deployment
Add authentication, authorization, per-case access controls, CSRF protection, shared rate limiting, request quotas, durable job queue, isolated workers, strict egress allowlists, secrets management, persistent encrypted storage, retention/deletion controls and signed audit trail. Current MVP is not designed for untrusted multi-user exposure.
