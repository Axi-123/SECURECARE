# SecureCare walkthrough

**00:00 · SecureCare — Who can see a medical record?**

Imagine a patient who wants to share a heart checkup, but keep other visits private. SecureCare demonstrates that choice with synthetic data.

**00:09 · Identity — One sign-in for four roles**

The patient, provider, researcher and administrator use the same sign-in page. The server determines the role.

**00:16 · Identity — A second check**

After the password, a time-based code completes authentication. The server replaces the short challenge with a secure session cookie.

**00:25 · Patient — From timeline to record**

Jane can see three encounters in her timeline. On the right, she can check who recently accessed her records.

**00:33 · Patient — Clinical findings**

Opening the cardiology visit reveals structured findings, including blood pressure and heart rate.

**00:39 · Patient — Consent by specialty**

Here, Jane has granted Doctor Smith access to cardiology. She can revoke that permission from the same row.

**00:47 · Patient — A separate request**

A request for another visit is still pending. Jane can review the reason before making a decision.

**00:53 · Provider — Authorized patients**

Switching to the provider, we see a searchable list of patients available to this account.

**00:59 · Provider — Continuity of care**

The patient profile brings together earlier encounters and recorded diagnoses for the next consultation.

**01:06 · Provider — Adding an encounter**

The clinician can add a new encounter, choose a specialty, and enter the diagnosis and clinical notes.

**01:13 · Provider — A link still requires permission**

A provider can copy a record link. Opening the link still requires a valid session and permission to read that record.

**01:20 · Researcher — Explore a synthetic cohort**

The research dashboard starts with four encounters across two subjects. The chart groups the encounters by specialty.

**01:28 · Researcher — Filter and compare**

Selecting cardiology narrows the result to one encounter. The grouping is now age band. This is a teaching example, not a clinical conclusion.

**01:38 · Researcher — Separate study approval**

The lab pilot uses a separate release process. Even a signed-in researcher must have a valid study assignment and approvals.

**01:46 · Administrator — Security operations**

The administrator can review incident severity, the event timeline, and audit integrity from one dashboard.

**01:53 · Administrator — Verify the audit history**

The audit ledger links each entry to the previous one using a hash. Verification checks the chain for changes.

**02:01 · Administrator — Simulated infrastructure**

These three storage nodes are simulated with local files. They let students explore replication and failover without running three cloud accounts.

**02:10 · Architecture — How a request travels**

The React client and FastAPI share one HTTPS address. Python services check the session, role, record ownership and consent before releasing data.

**02:21 · Architecture — How data is protected**

SQLite stores application state on a persistent volume. Each clinical record uses an individual encryption key, protected by a separate master key.

**02:31 · Architecture — From one result to two decisions**

The lab pilot tracks each value separately. A doctor may see an unchecked entry with a warning. Research packages exclude unchecked entries and enforce a minimum group size.

**02:42 · Architecture — What happens after a correction?**

Each package links to its included value versions. A correction flags affected packages and alerts recipients. Previously downloaded files cannot be recalled.

**02:52 · SecureCare — Four roles, one access policy**

That is the SecureCare prototype. You can explore the architecture online or review the implementation and tests on GitHub. Use synthetic data only.
