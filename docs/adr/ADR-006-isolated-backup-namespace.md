# ADR-006: Isolated Backup Namespace & Auth Audience

- **Status:** APPROVED
- **Date:** 2026-12-26

## Decision
Store optional E2EE cloud backup snapshots in an isolated PostgreSQL schema (`backup_vault`) and S3 prefix with a separate JWT/auth audience (`aud: secureauth-backup`), having zero foreign keys to `push_core.tenants`.

## Rationale
Ensures enterprise Push Auth tenant administrators can never inspect, enumerate, or delete a user's personal E2EE backup vault.
