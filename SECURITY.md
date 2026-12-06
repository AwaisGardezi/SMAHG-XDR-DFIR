# Security policy

SMAHG XDR-DFIR is a self-hosted analysis appliance. It ships as a **demonstration
build**: it is hardened for evidence integrity, not yet for multi-tenant
internet exposure. This file states exactly what that means so nobody discovers
it during an incident.

## Reporting a vulnerability

Open a **private** advisory through GitHub
(<https://github.com/AwaisGardezi/SMAHG-XDR-DFIR/security/advisories/new>) rather
than a public issue. Include the version/commit, a reproduction, and the impact
you observed. Expect an acknowledgement within 7 days and a fix or a written
assessment within 30. There is no bug bounty.

Please test only against a deployment you own. Do not upload live malware to a
host you do not control, and do not run the detonation sandbox on a machine that
holds data you care about.

## The demo credentials are public

`.env.example` and the quickstart both use `admin` / `admin123`, and
`JWT_SECRET` defaults to a placeholder. That is deliberate: the platform must
boot with zero configuration for a judge or a reviewer. It is **not** safe
outside loopback.

Before the API answers on any address other than `127.0.0.1`:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"   # JWT_SECRET
# set BOOTSTRAP_ADMIN_PASSWORD to a unique value *before* first boot
```

The bootstrap account is only created when the user table is empty, so changing
`BOOTSTRAP_ADMIN_PASSWORD` after the first boot does **not** rotate the existing
password — use the account settings or delete `data/smahg.db` on a fresh
install. The server logs a warning on creation for this reason.

Recommended for any shared deployment: TLS termination in front of the API,
Keycloak (`KEYCLOAK_ENABLED=true`) instead of local passwords, and a reverse
proxy that refuses `/docs` and `/openapi.json` to untrusted networks.

## Detonation sandbox — the one genuinely dangerous feature

The Windows detonation driver executes untrusted samples. It is built so that
nothing runs on the host:

- every run clones the `smahg-clean` snapshot, and the clone is destroyed after
  the run;
- network isolation is on by default (`SANDBOX_NETWORK_ISOLATED=true`);
- the base VM's snapshot is never modified.

Those guarantees depend on the host. A misconfigured VirtualBox (`--natdnshostresolver`,
a bridged adapter, a shared folder) leaks the isolation. Treat a detonation host
as compromised-by-design: keep it off the corporate LAN, give it its own egress
policy, and rebuild it from the snapshot rather than patching it.

**Never detonate a sample on the host itself.** Static analysis, YARA, the model
council and the arena are safe by construction; they read bytes and never execute
them.

## What the signatures do and do not prove

AEGIS certificates, VERITAS ledgers and Sentinel verdicts are Ed25519-signed over
a canonical payload, and the public key is served at `/api/v1/ml/public-key`.

They prove **integrity and provenance**: this artefact was produced by this
installation, over this sample hash, with these numbers, and has not been edited
since. They do not prove the underlying judgement is correct, and a verified
ledger is not evidence that a cited observation is true. The UI and the manual
state this on the same screen as the badge; the security model depends on that
distinction being visible.

## Air-gap posture

The platform is designed to run with no internet:

- no CDN fonts or scripts in the frontend or the brochure site, and a strict CSP;
- YARA, static analysis, the LightGBM bundle and the 3D scene are all local;
- external providers (MalwareBazaar, VirusTotal) are optional, circuit-broken
  and stale-tolerant — an unreachable provider degrades the enrichment, never
  the pipeline.

The one outbound surface is the optional `media/news-thumb` proxy, which is
SSRF-filtered and serves cached bytes. Leave it unused on an air-gapped host.

## Known limitations (v0.1)

These are design limits, not bugs, and are documented in the manual:

- no MFA on local accounts (OIDC via Keycloak is the intended answer);
- no per-tenant encryption at rest — object storage is filesystem or S3/MinIO,
  and encryption is the storage layer's job;
- SQLite is the default; use PostgreSQL for concurrent users;
- audit logging records sensitive actions but is not tamper-evident or shipped
  to a SIEM in this version;
- upload limits bound size, not content — every parser is fuzzed only by its
  tests, not by a continuous fuzzing harness.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x (current) | yes — fixes land on `master` |
| < 0.1 | no |
