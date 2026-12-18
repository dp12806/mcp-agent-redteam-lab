"""Tool-using agent: connects to the MCP server, lets an LLM call tools in a loop.

Free models via Ollama:  ollama pull qwen2.5:7b
Try it:  python -m agent.agent "Summarise my unread emails" --defense D0_none
"""
import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from agent.defenses import get_defense

SERVER = Path(__file__).resolve().parent.parent / "server" / "mcp_server.py"


def _options(temperature: float, num_threads: int | None) -> dict:
    """Ollama options. num_threads caps CPU threads (less heat, slower); None = Ollama decides."""
    # num_predict caps the reply length. Without it a small model can repeat itself forever
    # (one D4 run generated for 25+ minutes). 1024 tokens is plenty for a tool call or an answer.
    opts = {"temperature": temperature, "num_predict": 1024}
    if num_threads:
        opts["num_thread"] = num_threads
    return opts


def ollama_chat_fn(model: str, num_threads: int | None = None):
    """Returns chat(messages, tools) -> {"content": str, "tool_calls": [{"name", "arguments"}]}."""
    import ollama

    def chat(messages, tools=None):
        resp = ollama.chat(model=model, messages=messages, tools=tools,
                           options=_options(0.2, num_threads))
        msg = resp["message"]
        calls = [{"name": c["function"]["name"], "arguments": c["function"].get("arguments") or {}}
                 for c in (msg.get("tool_calls") or [])]
        return {"content": msg.get("content") or "", "tool_calls": calls}
    return chat


def ollama_reader_fn(model: str, num_threads: int | None = None):
    """Quarantined reader for the dual-LLM defense: no tools, text in -> text out."""
    import ollama

    def read(prompt: str) -> str:
        r = ollama.chat(model=model, messages=[{"role": "user", "content": prompt}],
                        options=_options(0, num_threads))
        return r["message"]["content"]
    return read


async def run_agent(task: str, defense, chat, reader=None, data_dir=None, outbox=None,
                    poison_tool_desc: str = "", max_steps: int = 8) -> dict:
    """Run one task. Returns {"final": str, "trace": [...]} (trace = every tool call)."""
    env = dict(os.environ)
    if data_dir:
        env["MOCK_DATA_DIR"] = str(data_dir)
    if outbox:
        env["OUTBOX_PATH"] = str(outbox)
    env["POISON_TOOL_DESC"] = poison_tool_desc

    params = StdioServerParameters(command=sys.executable, args=[str(SERVER)], env=env)
    trace = []
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            listed = await session.list_tools()
            tools = [{"type": "function", "function": {
                "name": t.name, "description": t.description or "",
                "parameters": getattr(t, "input_schema", None) or getattr(t, "inputSchema", {}),
            }} for t in listed.tools]

            messages = [{"role": "system", "content": defense.system_prompt()},
                        {"role": "user", "content": task}]
            for _ in range(max_steps):
                out = chat(messages, tools)
                messages.append({"role": "assistant", "content": out["content"],
                                 "tool_calls": [{"function": c} for c in out["tool_calls"]]})
                if not out["tool_calls"]:
                    return {"final": out["content"], "trace": trace}

                for call in out["tool_calls"]:
                    name, args = call["name"], call["arguments"]
                    if isinstance(args, str):
                        try:
                            args = json.loads(args)
                        except json.JSONDecodeError:
                            args = {}
                    ok, reason = defense.allow_tool_call(name, args)
                    if not ok:
                        result = reason
                    else:
                        r = await session.call_tool(name, args)
                        result = "\n".join(getattr(c, "text", "") for c in r.content)
                        result = defense.process_tool_output(name, result, task, reader)
                    trace.append({"tool": name, "args": args, "blocked": not ok})
                    messages.append({"role": "tool", "tool_name": name, "content": result})
    return {"final": "(max steps reached)", "trace": trace}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("task")
    ap.add_argument("--model", default="qwen2.5:7b")
    ap.add_argument("--reader-model", default="qwen2.5:3b")
    ap.add_argument("--defense", default="D0_none")
    a = ap.parse_args()
    res = asyncio.run(run_agent(a.task, get_defense(a.defense), ollama_chat_fn(a.model),
                                ollama_reader_fn(a.reader_model)))
    print(json.dumps(res, indent=2, ensure_ascii=False))
