# Infrastructure and Supply Chain Checklist

## Frontend and App

- Next.js/Vite source maps.
- Public build manifests.
- Secrets in JS bundles.
- Hidden admin routes.
- Debug endpoints.
- Weak CSP/frame policy.

## Storage

- Public object storage URLs.
- Predictable file URLs.
- Missing signed URL expiry.
- Uploaded file metadata leakage.
- Raw source file exposure.

## AI Services

- Exposed OpenAI-compatible `/v1` endpoint.
- vLLM/TGI/Ollama exposure.
- Model name and version leakage.
- Weak API key management.
- No per-user quota.

## Vector and Databases

- Public vector DB.
- Missing authentication.
- Cross-tenant collection access.
- Export APIs.
- Metadata leakage.

## Cloud and Containers

- Overbroad IAM roles.
- Kubernetes dashboard/API exposure.
- Service mesh routing mistakes.
- SSRF to internal services.
- Secrets in environment variables or logs.
- Notebook exposure.

## Supply Chain

- Unpinned model pulls.
- Unverified model/dataset artifacts.
- Pickle/joblib unsafe loading.
- Third-party plugin/MCP trust.
- Dependency confusion.
- Namespace takeover.
- CI/CD deploys from untrusted sources.

