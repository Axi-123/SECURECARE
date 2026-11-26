# SecureCare project instructions

- Preserve working Streamlit workflows and existing encrypted data during migration. Keep role policy, consent, encryption, auditing and storage in securecare_core. Future FastAPI handlers should call those services and derive identity from an authenticated session.
- Build future React views in TypeScript. Keep the public site distinct from authenticated navigation. Use consistent typography and controls, responsive layouts, semantic labels, visible keyboard focus and clear loading, empty, error and success states.
- Use synthetic data in examples. Keep credentials, MFA seeds, encryption keys, private documents, runtime data and exports outside Git and logs. Keep demo helpers local. Check role, ownership and consent server-side before reading or writing records.
- Run the existing pytest suite for core changes. Exercise the affected role workflow and add regression coverage where needed. Test new API and UI paths as those layers arrive. Use isolated fixtures for mutations and tamper checks.
- Read PLAN.md and relevant call sites first. Batch targeted searches, reuse existing modules, limit diffs to the phase requested and report verified outcomes and blockers concisely.
