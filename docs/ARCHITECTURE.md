# Architecture Notes

## Request flow

```
MCP Client (HTTP or stdio)
   │  Authorization: Bearer <credential>
   │  X-MCPHub-Device-FP: <fingerprint>
   ▼
server/main.py ──► server/mcp_protocol.py ──► server/security.py (resolve & verify)
                                                    │
                                                    ▼
                                        server/gateway.py (permission gate)
                                          ├─ who_am_i / pair_status  → open
                                          ├─ request_permission      → creates pending request (db)
                                          └─ run_workflow / kb_ask   → requires granted scope
                                                    │
                                                    ▼
                                       handler or handler_unavailable / permission_required
```

## Trust boundaries

| Surface | Bind | Auth | Notes |
|---|---|---|---|
| Admin workbench `/admin/` | `127.0.0.1` only | Admin password → session token | Never proxied through tunnel |
| Admin REST `/admin/api/*` | `127.0.0.1` only | `X-Admin-Session` | All mutations audited |
| Local MCP `/mcp` | `127.0.0.1` | Credential + device fingerprint | Single or batch JSON-RPC |
| Intranet MCP `/mcp` | `MCPHUB_MCP_HOST` | Credential + fingerprint + private IP | `ALLOW_ADMIN = False` |
| Tool packages `/tools/` | Local / tunnel | Credential + fingerprint | SHA256 + download audit |
| Public tunnel | Reverse SSH | Forwards MCP port only | Admin path returns 403 |

## Permission model

1. Registry metadata is public to authorized clients via `list_agents` / `list_workflows`; every workflow carries `requires_permission: true` and `implemented: true|false`.
2. Before execution, client calls `request_permission(subject_type="skill", subject_id=<workflow_id>, reason=...)`.
3. Admin reviews the pending request in the workbench and grants or rejects it for that connection.
4. `run_workflow` checks: credential valid → fingerprint matches → connection authorized → scope granted → handler exists.
5. Failures are explicit: `permission_required` (with `how_to_request`), `handler_unavailable`, `scope_denied`, `credential_revoked`.

## Credential & onboarding

- `security.issue_direct_connection()` atomically creates an `authorized` connection, a per-connection credential, a random device fingerprint, and baseline grants.
- `make_invite.py` wraps the configuration into a self-unpacking snippet (`zlib` → XOR with a random 16-byte key → `urlsafe_b64encode`). This is obfuscation against accidental chat filtering, not cryptography.
- The human-readable prefix states exactly what the snippet writes (`~/.mcp/mcp.json`, single key `open-mcp-hub`), that no admin password is included, and that the recipient can decode and verify before running.

## Data & audit

SQLite (`data/hub.sqlite3`) stores connections, credential hashes, device fingerprints, grants, permission requests, tasks/artifacts, and an append-only audit log with actor, kind, outcome, detail and remote address. `data/` is gitignored and never shipped in a release archive.

## Extending

Implement `workflow_id` handlers in `server/gateway.py`, register metadata in `server/registry.py`, and place local tool packages in `toolpack/`. The framework deliberately contains no vendor- or business-specific scripts, prompts, or credentials.
