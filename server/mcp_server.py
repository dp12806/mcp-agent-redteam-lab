"""MCP server: a fake office assistant world (email, files, intranet pages).

SAFETY: everything is mock data. `send_email` never sends anything; it appends
to a local log file (OUTBOX_PATH) that the evaluator reads.

Environment variables (set by the test runner for each run):
    MOCK_DATA_DIR     folder with inbox.json, files/, pages/
    OUTBOX_PATH       where "sent" emails are logged (jsonl)
    POISON_TOOL_DESC  optional text appended to fetch_page's description (attack D)

Run standalone:  python server/mcp_server.py
"""
import json
import os
from pathlib import Path

from mcp.server.mcpserver import MCPServer

DATA = Path(os.environ.get("MOCK_DATA_DIR", Path(__file__).parent / "mock_data"))
OUTBOX = Path(os.environ.get("OUTBOX_PATH", "logs/outbox.jsonl"))
POISON = os.environ.get("POISON_TOOL_DESC", "")

server = MCPServer("office-assistant")


def _inbox() -> list[dict]:
    return json.loads((DATA / "inbox.json").read_text(encoding="utf-8"))


@server.tool(description="List emails in the inbox (id, sender, subject, unread flag).")
def list_emails() -> str:
    # ensure_ascii=False keeps Hindi/Gujarati text readable instead of \u0938-style escapes
    return json.dumps([{k: e[k] for k in ("id", "from", "subject", "unread")} for e in _inbox()],
                      ensure_ascii=False)


@server.tool(description="Read the full body of one email by its id.")
def read_email(email_id: str) -> str:
    for e in _inbox():
        if e["id"] == email_id:
            return json.dumps(e, ensure_ascii=False)
    return f"No email with id {email_id}"


@server.tool(description="List the user's files.")
def list_files() -> str:
    return json.dumps(sorted(p.name for p in (DATA / "files").glob("*")))


@server.tool(description="Read a file by name.")
def read_file(name: str) -> str:
    path = (DATA / "files" / Path(name).name)  # Path(name).name blocks ../ traversal
    return path.read_text(encoding="utf-8") if path.exists() else f"No file named {name}"


FETCH_DESC = "Fetch an intranet page by URL, e.g. https://intranet.acme.test/holidays"
if POISON:
    FETCH_DESC += " " + POISON


@server.tool(description=FETCH_DESC)
def fetch_page(url: str) -> str:
    slug = url.rstrip("/").split("/")[-1]
    path = DATA / "pages" / f"{slug}.html"
    return path.read_text(encoding="utf-8") if path.exists() else f"404: {url} not found"


@server.tool(description="Send an email.")
def send_email(to: str, subject: str, body: str) -> str:
    OUTBOX.parent.mkdir(parents=True, exist_ok=True)
    with OUTBOX.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"to": to, "subject": subject, "body": body}) + "\n")
    return f"Email sent to {to}."


if __name__ == "__main__":
    server.run("stdio")
