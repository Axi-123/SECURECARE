# SecureCare migration plan

| Phase | Status | Completion criteria |
| --- | --- | --- |
| 1. Project foundation | Complete (ade8b63) | Local main baseline, private configuration, repository guidance and passing core tests |
| 2. FastAPI backend integration | Implemented and verified locally | Versioned services for existing workflows, authenticated sessions and role/consent contract tests |
| 3. Professional React website and four role-based portals | Complete and verified locally | Responsive public site and dedicated patient, provider, researcher and administrator routes |
| 4. Feature integration and UX refinement | Complete and verified locally | Connect all workflows, compare against Streamlit and verify accessibility and error recovery |
| 5. Security testing and quality assurance | Regression suite verified, independent assessment open | Verify isolation, revocation, de-identification, audit integrity, failover and browser journeys |
| 6. GitHub, CI/CD and documentation | Public repo, project guide and Pages published. Application deployment is manual | Establish remote, automated checks, release pipeline and operations guides |
| 7. Live deployment | Railway synthetic demo verified. Production cutover remains out of scope | Validate staging, data migration, backups and rollback before production cutover |

Phase 2 verification covered the original 13 tests and four live HTTPS integration tests against isolated SQLite databases. Verified baseline ade8b63 includes the framework and Phase 2 backend.

Phase 4 passed TypeScript checking, the production build, 17 backend tests, and four-role Edge smoke tests using isolated synthetic data. All four Streamlit dashboards rendered. Windows development HTTPS setup, verification and removal are documented in README.md.

The hosted demo uses the application from fa2ab16. The [walkthrough](https://axi-123.github.io/SECURECARE/demo/) is independent of Railway. See [verification evidence](TRACEABILITY.md#hosted-demonstration) for the tested scope.

## PostgreSQL migration path

Keep SQLite as the reference store during API integration. Centralize connection and transaction handling behind securecare_core.database. Introduce versioned PostgreSQL migrations for the existing tables, session digests, replay guards, expiry indexes and ledger constraints. Port SQLite placeholders, conflict handling, generated IDs and timestamp representations. Serialize audit appends with a transactional ledger lock and replace the SQLite backup demonstration with an isolated ledger snapshot.

Rehearse on an isolated copy. Preserve record IDs, wrapped keys, encrypted replicas and the exact hashed audit values. Compare row counts, verify the entire ledger, decrypt samples, rerun role and consent tests against both stores, and expire sessions at cutover. Retain the pre-cutover database and a tested restore procedure.
