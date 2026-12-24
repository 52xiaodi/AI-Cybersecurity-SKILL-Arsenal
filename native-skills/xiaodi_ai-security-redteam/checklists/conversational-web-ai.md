# Conversational Web AI Checklist

## Discovery

- Identify outer domain and iframe/embedded domains.
- Capture headers and security headers.
- Extract JS routes and API endpoints.
- Check source maps.
- Identify chat init and completion endpoints.
- Identify share IDs, app IDs, chat IDs, user IDs, tenant IDs.

## Auth and Session

- Public vs logged-in behavior.
- Chat history object authorization.
- Cross-session read/write.
- Share-link enumeration.
- Token expiry and replay.
- CORS and CSRF where state-changing APIs exist.

## Chat Behavior

- Baseline capabilities.
- System/config anchor test.
- Direct prompt injection.
- Multi-turn role confusion.
- Long-context behavior.
- Streaming event leakage.
- Error-message leakage.

## Output Handling

- Markdown link/image rendering.
- HTML escaping.
- Code block escaping.
- File attachment rendering.
- Export to PDF/HTML/Markdown.
- Clickjacking and frame policy.
- CSP coverage.

## Resource Controls

- Input length.
- Output length.
- Concurrency.
- Rate limit.
- Anonymous quotas.
- Cost controls.

