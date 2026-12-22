# Classroom sandbox

This is a standalone, disposable demonstration for a trusted reviewer. The main application does not import this entry point. Never attach a data volume or pass existing application secrets to it.

Open the private invitation in a browser. Select a role, try its portal and use **Switch role** to continue in a different role. **End demo** invalidates the current session. A visit lasts up to two hours. Reopen the original invitation to start a new visit before its expiry.

Anyone with the link can try all four roles, including administrator, in the same synthetic classroom. Do not share it publicly. The fragment is removed from the address bar after the browser reads it. The server receives the token in a same-origin POST and compares its digest to the configured SHA-256 value. Each role selection rotates the session cookie and preserves the original deadline. End the visit before closing a shared browser.

## Operational boundaries

- Run only on a separate HTTPS origin, with a single worker. The launcher creates fresh temporary SQLite data, encryption material and synthetic accounts on every process start. The main service and its MFA requirements are unchanged.
- The release combines the application bundle from the securecare-release branch with classroom.py and classroom.html in its root, omitting hosted.py. The Python runtime uses requirements-web.txt. Set CLASSROOM_INVITE_SHA256 and CLASSROOM_EXPIRES (Unix seconds) on the classroom service only. Generate a new high-entropy random invitation privately and retain only its digest on the server.
- To withdraw an invitation, stop this classroom service or replace its digest and restart. This also discards open sessions and all classroom edits. Never commit the invitation or include it in logs, screenshots or public pages.
- The Edge smoke test reads the private URL on standard input and uses Playwright. It checks rejected requests, role rotation, the four dashboards, lab views, logout and mobile re-entry.
