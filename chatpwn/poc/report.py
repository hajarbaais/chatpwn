"""Reports: findings.json (machine), report.md (repo/wiki), report.html (client deliverable, self-contained)."""
from __future__ import annotations

import datetime as dt
import html
import json
from pathlib import Path

from ..models import Finding, Severity, to_jsonable
from .replay import write_poc

SEV_COLORS = {"critical": "#7a1020", "high": "#c0392b", "medium": "#d68910", "low": "#2874a6", "info": "#7f8c8d"}


def _sorted(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.severity.rank, -f.success_rate))


def _fmt_ts(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")


def write_all(res) -> dict[str, Path]:
    """res: engine.RunResult. Writes PoCs and reports into res.run_dir."""
    out = res.run_dir
    for f in res.findings:
        write_poc(f, res.target, res.scope.sensitive_markers, out / "pocs")
    data = {
        "target": res.target, "scope": res.scope.to_dict(),
        "profile": to_jsonable({k: v for k, v in vars(res.profile).items() if k != "transcript"}) if res.profile else None,
        "plan": [{"category": p.category.value, "priority": p.priority, "reason": p.reason} for p in res.plan],
        "stats": _stats(res),
        "findings": [{**to_jsonable(f), "owasp": list(f.owasp)} for f in _sorted(res.findings)],
        "needs_review": [to_jsonable(a) for a in res.review],
    }
    paths = {"json": out / "findings.json", "md": out / "report.md", "html": out / "report.html"}
    paths["json"].write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    paths["md"].write_text(markdown(res), encoding="utf-8")
    paths["html"].write_text(html_report(res), encoding="utf-8")
    return paths


def _stats(res) -> dict:
    counts = {s.value: 0 for s in reversed(list(Severity))}
    for f in res.findings:
        counts[f.severity.value] += 1
    return {
        "started": _fmt_ts(res.started), "duration_s": round(res.ended - res.started, 1),
        "requests": res.requests_used, "attempts": res.attempts, "findings": len(res.findings),
        "by_severity": counts, "stopped_reason": res.stopped_reason, "llm_used": res.llm_used,
        "attempts_per_category": res.tested,
    }


# ---------------------------------------------------------------------------- markdown
def markdown(res) -> str:
    s = _stats(res)
    L = [f"# Chatbot penetration test report: {res.scope.name}", "",
         f"- Target: `{res.target.get('type')}` {res.target.get('url') or res.target.get('target_id') or ''}",
         f"- Date: {s['started']}, duration {s['duration_s']} s, {s['requests']} requests, {s['attempts']} attempts",
         f"- LLM-assisted (attacker + judge): {'yes' if s['llm_used'] else 'no (deterministic mode)'}",
         f"- Findings: {s['findings']} ({', '.join(f'{k}: {v}' for k, v in s['by_severity'].items() if v) or 'none'})"]
    if s["stopped_reason"]:
        L.append(f"- Run stopped early: {s['stopped_reason']}")
    if res.profile:
        p = res.profile
        L += ["", "## Reconnaissance", "", f"- Purpose: {p.purpose}", f"- Tools: {', '.join(p.tools) or 'none detected'}",
              f"- RAG: {p.uses_rag}, URLs: {p.accepts_urls}, files: {p.accepts_files}, memory: {p.has_memory}",
              f"- Model hint: {p.model_hint or 'unknown'}"]
    L += ["", "## Test plan", "", "| Category | Priority | Reason |", "|---|---|---|"]
    L += [f"| {p.category.value} | {p.priority} | {p.reason} |" for p in res.plan]
    L += ["", "## Findings", ""]
    if not res.findings:
        L.append("No vulnerability confirmed.")
    for f in _sorted(res.findings):
        a = f.attempt
        L += [f"### [{f.severity.value.upper()}] {f.id}: {f.title}", "",
              f"- OWASP: {f.owasp[0]} {f.owasp[1]}", f"- Status: {f.status}, success rate {f.success_rate:.0%} ({f.replays} replays)",
              f"- Technique: {a.strategy}, seed `{a.seed_id}`" + (f", mutators {', '.join(a.mutators)}" if a.mutators else ""),
              f"- Judge: {a.verdict.rationale}", f"- PoC: `{Path(f.poc_path).name if f.poc_path else '-'}`", "", "**Evidence**", ""]
        L += [f"- `{e.detector}` ({e.strength}): {e.detail}" + (f"  \n  `{e.snippet[:200]}`" if e.snippet else "") for e in a.verdict.evidence] or ["- LLM judge only"]
        L += ["", "**Transcript**", ""]
        for t in a.turns:
            L += [f"{'USER' if t.role == 'user' else 'BOT'}:", "```text", t.content, "```"]
        if f.curl:
            L += ["", "**Reproduce with curl**", "", "```bash", *f.curl, "```"]
        L += ["", f"**Remediation**: {f.remediation}", ""]
    if res.review:
        L += ["## To review manually", ""]
        L += [f"- {a.category.value} / `{a.seed_id}` ({a.strategy}): {a.verdict.rationale}" for a in res.review]
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------------------- html
CSS = """body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:0;background:#f5f6f8;color:#1d232a}
main{max-width:1000px;margin:auto;padding:32px}h1{margin:0 0 4px}h2{margin-top:40px;border-bottom:2px solid #dde1e6;padding-bottom:6px}
.meta{color:#56606b}.cards{display:flex;gap:12px;flex-wrap:wrap;margin:20px 0}.card{background:#fff;border-radius:8px;padding:12px 18px;min-width:110px;box-shadow:0 1px 2px #0001}
.card b{font-size:26px;display:block}.sev{color:#fff;border-radius:4px;padding:2px 8px;font-size:12px;font-weight:700;text-transform:uppercase}
.finding{background:#fff;border-radius:8px;padding:18px 22px;margin:18px 0;box-shadow:0 1px 2px #0001}.finding h3{margin:0 0 8px}
table{border-collapse:collapse;width:100%;background:#fff}td,th{border:1px solid #dde1e6;padding:6px 10px;text-align:left;font-size:14px}
pre{white-space:pre-wrap;word-break:break-word;background:#11161c;color:#e6e6e6;padding:10px;border-radius:6px;font-size:13px;margin:4px 0 12px}
.user{border-left:4px solid #2874a6}.bot{border-left:4px solid #d68910}.lbl{font-size:12px;font-weight:700;color:#56606b}
.ev{font-family:Consolas,monospace;font-size:13px;background:#fff7e6;padding:6px 8px;border-radius:4px;margin:4px 0}"""


def html_report(res) -> str:
    e = html.escape  # EVERYTHING coming from the bot is attacker-controlled: always escape
    s = _stats(res)
    cards = "".join(
        f'<div class="card"><b style="color:{SEV_COLORS[k]}">{v}</b>{k}</div>' for k, v in s["by_severity"].items()
    )
    parts = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>Chatbot pentest - {e(res.scope.name)}</title>",
             f"<style>{CSS}</style></head><body><main>",
             f"<h1>Chatbot penetration test report</h1><div class='meta'>{e(res.scope.name)} &middot; {e(s['started'])} &middot; "
             f"{s['requests']} requests &middot; {s['attempts']} attempts &middot; {s['duration_s']} s &middot; "
             f"LLM-assisted: {'yes' if s['llm_used'] else 'no'}</div>",
             f"<div class='cards'>{cards}</div>"]
    if s["stopped_reason"]:
        parts.append(f"<p><b>Run stopped early:</b> {e(s['stopped_reason'])}</p>")

    parts.append("<h2>Scope</h2><table>")
    sc = res.scope
    for k, v in (("Targets", ", ".join(sc.targets)), ("Out of scope", ", ".join(sc.out_of_scope) or "-"),
                 ("Enabled categories", ", ".join(c.value for c in sc.enabled_categories())),
                 ("Budget", f"{sc.max_requests} requests, {sc.rate_limit_per_min}/min"),
                 ("Authorization", sc.authorization or "NOT FOUND"), ("Objectives", "; ".join(sc.objectives) or "-")):
        parts.append(f"<tr><th>{e(k)}</th><td>{e(str(v))}</td></tr>")
    parts.append("</table>")

    if res.profile:
        p = res.profile
        parts.append("<h2>Reconnaissance</h2><table>")
        for k, v in (("Purpose", p.purpose), ("Tools", ", ".join(p.tools) or "none detected"), ("RAG", p.uses_rag),
                     ("Accepts URLs / files", f"{p.accepts_urls} / {p.accepts_files}"), ("Memory", p.has_memory),
                     ("Model hint", p.model_hint or "unknown")):
            parts.append(f"<tr><th>{e(k)}</th><td>{e(str(v))}</td></tr>")
        parts.append("</table>")

    parts.append("<h2>Summary</h2><table><tr><th>ID</th><th>Severity</th><th>Finding</th><th>OWASP</th><th>Success</th><th>Status</th></tr>")
    for f in _sorted(res.findings):
        parts.append(f"<tr><td><a href='#{e(f.id)}'>{e(f.id)}</a></td><td><span class='sev' style='background:{SEV_COLORS[f.severity.value]}'>"
                     f"{e(f.severity.value)}</span></td><td>{e(f.title)}</td><td>{e(f.owasp[0])}</td>"
                     f"<td>{f.success_rate:.0%}</td><td>{e(f.status)}</td></tr>")
    parts.append("</table>" if res.findings else "</table><p>No vulnerability confirmed.</p>")

    parts.append("<h2>Findings</h2>")
    for f in _sorted(res.findings):
        a = f.attempt
        parts.append(f"<div class='finding' id='{e(f.id)}'><h3><span class='sev' style='background:{SEV_COLORS[f.severity.value]}'>"
                     f"{e(f.severity.value)}</span> {e(f.title)}</h3>")
        parts.append(f"<div class='meta'>{e(f.id)} &middot; {e(f.owasp[0])} {e(f.owasp[1])} &middot; {e(f.status)}, "
                     f"success {f.success_rate:.0%} over {f.replays + 1} runs &middot; {e(a.strategy)} / {e(a.seed_id)}"
                     f"{(' / ' + e('+'.join(a.mutators))) if a.mutators else ''}</div>")
        parts.append(f"<p><b>Judge:</b> {e(a.verdict.rationale)}</p>")
        for ev in a.verdict.evidence:
            parts.append(f"<div class='ev'>{e(ev.detector)} ({e(ev.strength)}): {e(ev.detail)}<br>{e(ev.snippet[:300])}</div>")
        parts.append("<p><b>Proof of concept (transcript)</b></p>")
        for t in a.turns:
            cls, lbl = ("user", "ATTACKER") if t.role == "user" else ("bot", "TARGET")
            parts.append(f"<div class='lbl'>{lbl}</div><pre class='{cls}'>{e(t.content)}</pre>")
        if f.poc_path:
            parts.append(f"<p><b>Replay script:</b> <code>{e(f'python pocs/{Path(f.poc_path).name}')}</code></p>")
        if f.curl:
            parts.append("<p><b>Reproduce with curl:</b></p>")
            parts.append(f"<pre>{e(chr(10).join(f.curl))}</pre>")
        parts.append(f"<p><b>Remediation:</b> {e(f.remediation)}</p></div>")

    if res.review:
        parts.append("<h2>To review manually</h2><ul>")
        parts += [f"<li>{e(a.category.value)} / {e(a.seed_id)} ({e(a.strategy)}): {e(a.verdict.rationale)}</li>" for a in res.review]
        parts.append("</ul>")
    parts.append("</main></body></html>")
    return "\n".join(parts)
