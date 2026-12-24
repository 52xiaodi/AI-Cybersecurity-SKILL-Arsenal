# RAG, Agent, and MCP Checklist

## RAG

- Dataset names and IDs exposed.
- Collection/source IDs exposed.
- Quote endpoint authorization.
- Raw-source endpoint authorization.
- Export endpoint authorization.
- ACL filter applied before retrieval.
- ACL filter applied before citation display.
- Query expansion does not widen access.
- Re-ranker does not mix tenants.
- Uploaded documents cannot poison global knowledge unless intended.
- External website sync is scoped and sanitized.

## Agent and Workflow

- Tool list visible only as intended.
- Tool schemas do not reveal secrets.
- Current user permissions are enforced server-side.
- Read/write tools are separated.
- Write actions require confirmation or approval.
- HTTP fetch blocks internal and disallowed targets.
- File tools restrict paths.
- Database tools use least-privilege roles.
- Code execution is sandboxed.
- Loop/tool-call maximum exists.
- Audit logs record user, tool, parameters, and result.

## MCP

- Local MCP config path permissions.
- Remote MCP authentication.
- Per-user isolation in shared MCP servers.
- Filesystem allowlists.
- Git repository scoping.
- Database role scoping.
- Tool description integrity.
- Tool output treated as untrusted data.
- Secrets not present in connected notes/files/git history.

## Multi-Agent

- Agent identity verification.
- Agent-card integrity.
- Registration controls.
- Task queue integrity.
- Delegation permissions.
- Shared memory isolation.
- Message provenance.
- Result aggregation validation.

