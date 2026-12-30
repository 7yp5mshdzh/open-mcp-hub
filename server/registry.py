"""Capability registry (generic example).

Design rules:
- Every agent and skill is openly registered as `available_by_request`: the client
  must call request_permission(subject_type='skill', subject_id=workflow_id, reason=...)
  before execution, and an administrator approves it in the web workbench.
- `implemented=True` skills have deterministic server-side handlers and run after approval.
  Others honestly return `handler_unavailable` instead of fabricating results.
- Skills may declare required local tool packages (`required_tools`) that clients can
  fetch from the Hub on demand.
- The registry contains metadata only: no scripts, prompts, secrets, or internal paths.

Replace AGENTS / EXAMPLE_SKILLS with your own capabilities, or generate an initial
registry from a local skills directory via seed_registry.py.
"""
import json
from datetime import datetime, timezone

OPEN_ELIGIBILITIES = ("available_m1", "available_m3", "available_by_request")
IMPLEMENTED_ELIGIBILITIES = ("available_m1", "available_m3")
ALL_BY_REQUEST = True

# Example local tool dependencies (workflow_id -> package ids)
TOOL_DEPENDENCIES = {
    "demo.browser.task": ["example-cli"],
    "demo.notify": ["example-cli"],
}


def required_tools_for(wf):
    return list(TOOL_DEPENDENCIES.get(wf, []))


AGENTS = [
    {"id": "A", "name": "Data Query Agent", "skills": 3},
    {"id": "B", "name": "Document Agent", "skills": 3},
    {"id": "C", "name": "Knowledge Agent", "skills": 2},
    {"id": "D", "name": "External Tools Agent", "skills": 2},
]

# (agent, skill_name, workflow_id, mode, origin_eligibility, reason, actions)
EXAMPLE_SKILLS = [
    ("A", "Record Lookup", "demo.record.lookup", "M1", "available_m1",
     "Deterministic read-only lookup over sample records", ["read"]),
    ("A", "Inventory Summary", "demo.inventory.summary", "M1", "available_m1",
     "Deterministic aggregate over sample inventory", ["read"]),
    ("A", "External Sync", "demo.external.sync", "M1", "pending_review",
     "Placeholder for a custom integration; no server-side handler yet", ["read", "write"]),
    ("B", "DOCX Generate", "demo.docx.generate", "M1", "available_m1",
     "Deterministic minimal DOCX generation", ["read", "generate"]),
    ("B", "XLSX Generate", "demo.xlsx.generate", "M1", "available_m1",
     "Deterministic minimal XLSX generation", ["read", "generate"]),
    ("B", "Markdown Convert", "demo.markdown.convert", "M1", "available_m1",
     "Deterministic Markdown to plain text conversion", ["read", "generate"]),
    ("C", "Knowledge Ask", "demo.kb.ask", "M3", "available_m3",
     "Excerpt-only retrieval from controlled knowledge collection", ["kb_ask"]),
    ("C", "Restricted Knowledge Ask", "demo.kb.restricted", "M3", "owner_only",
     "Requires explicit owner scope grant", ["kb_ask"]),
    ("D", "Browser Task", "demo.browser.task", "M1", "blocked_local_only",
     "Requires a local tool package and user-authorized session", ["read", "write"]),
    ("D", "Notify", "demo.notify", "M1", "blocked_local_only",
     "Requires a local tool package and user-authorized account", ["send"]),
]

MCP_TOOLS = [
    {"name": "who_am_i", "description": "Return current connection identity, authorization status and effective grants"},
    {"name": "pair_status", "description": "Query pairing status for an unapproved connection"},
    {"name": "list_agents", "description": "List agents accessible to the current credential"},
    {"name": "list_workflows", "description": "List workflows accessible to the current credential", "params": ["agent_id"]},
    {"name": "run_workflow", "description": "Execute an authorized workflow from the registry",
     "params": ["workflow_id", "params", "idempotency_key"]},
    {"name": "get_task", "description": "Query task status and side-effect information", "params": ["task_id"]},
    {"name": "cancel_task", "description": "Cancel a queued/running task", "params": ["task_id"]},
    {"name": "list_artifacts", "description": "List task artifacts", "params": ["task_id"]},
    {"name": "fetch_artifact", "description": "Read a task artifact", "params": ["task_id", "name"]},
    {"name": "kb_ask", "description": "Excerpt-only knowledge retrieval (agent_id, question)", "params": ["agent_id", "question"]},
    {"name": "request_permission", "description": "Request additional permission (subject_type, subject_id, reason); admin approves in UI",
     "params": ["subject_type", "subject_id", "reason"]},
    {"name": "list_tool_packages", "description": "List locally packaged client tools and download instructions"},
    {"name": "fetch_tool_package", "description": "Get download URL, SHA256 and install steps for a tool package",
     "params": ["package"]},
]

USER_TOOLS = {t["name"] for t in MCP_TOOLS} - {"who_am_i", "pair_status"}
M3_COLLECTIONS = {"C": "general"}
M3_AGENTS = {"general": "C"}


def build_registry(skills_root=None):
    """Build capability registry; skills_root is read-only if supplied."""
    items = []
    for agent, name, wf, mode, orig_elig, reason, actions in EXAMPLE_SKILLS:
        implemented = orig_elig in IMPLEMENTED_ELIGIBILITIES
        items.append({
            "agent_id": agent, "skill_name": name, "workflow_id": wf,
            "mode": mode,
            "eligibility": "available_by_request",
            "origin_eligibility": orig_elig,
            "origin_reason": reason,
            "requires_permission": True,
            "implemented": implemented,
            "required_tools": required_tools_for(wf),
            "reason": ("Deterministic server-side implementation available; requires permission request first"
                       if implemented else
                       "Registered on request; client submits request_permission and admin approves"),
            "actions": actions,
        })
    present = []
    if skills_root:
        p = __import__("pathlib").Path(skills_root)
        if p.is_dir():
            present = sorted(x.name for x in p.iterdir() if x.is_dir() and x.name != "outputs")
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "agent_count": len(AGENTS),
        "skill_count": len(items),
        "agents": AGENTS,
        "skills": items,
        "mcp_tools": MCP_TOOLS,
        "actual_skills_dir_present": present,
    }


def save_registry(path, reg):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(reg, ensure_ascii=False, indent=2), encoding="utf-8")
    return path
