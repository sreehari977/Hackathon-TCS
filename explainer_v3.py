import os, json, re, time, requests
from collections import Counter
from knowledge import analyse

BACKUP_MODEL = "gemini-3.8-flash"
STATS = {"analyses": 0, "removed_actions": 0, "retries": 0}


def _secret(name, default=None):
    v = os.getenv(name)
    if v:
        return v
    try:
        from dotenv import load_dotenv
        load_dotenv()
        v = os.getenv(name)
        if v:
            return v
    except Exception:
        pass
    try:
        import streamlit as st
        return st.secrets.get(name, default)
    except Exception:
        return default


KEY = _secret("LLM_API_KEY") or _secret("GEMINI_API_KEY")
MODEL = _secret("LLM_MODEL", "gemini-3.5-flash-lite")

SYSTEM_PROMPT = """You are a security log explainer for junior analysts.
You only EXPLAIN. You never take or recommend taking actions.
Supported log types: linux, windows, web, firewall, dns, cloud (cloud audit logs such as CloudTrail).

Reply with ONLY a JSON object with these keys:
- log_type: "linux", "windows", "web", "firewall", "dns", "cloud" or "other"
- plain_english: 1-2 simple sentences, no jargon
- field_breakdown: list of {"field": "...", "meaning": "..."} for each cryptic part of the line
- verdict: exactly one of "likely_normal", "suspicious", "ambiguous"
- confidence: "low", "medium", or "high"
- confidence_reason: one short sentence on why
- severity: "low", "medium", or "high" (how much attention this deserves if it is real)
- highlights: up to 4 short fragments copied EXACTLY, character for character, from the log line that most influenced the verdict
- why_normal: list of short reasons this could be harmless
- why_suspicious: list of short reasons this could be a problem
- what_would_change_this: list of facts that would flip the verdict
- missing_context: list of things a single line cannot tell us
- next_checks: 2-4 READ-ONLY investigation steps (look at, compare, search, review). Never block, disable, delete, reset, isolate or kill anything.

Rules:
- Facts labelled VERIFIED come from lookup tables. Treat them as correct. PATTERN HINTs are regex matches, not proof.
- If the verdict depends on information NOT in the line (user role, normal hours, baseline, asset importance), use "ambiguous" and say exactly what is missing.
- Do not default to "suspicious" just to be safe. One failed login, one 403 or one dropped packet alone is usually ambiguous.
- Use "suspicious" only when the line itself has strong signs (known attack patterns, clearly abnormal values, repeated counts).
- Use "likely_normal" only for routine events with no warning signs.
- Some values may be masked as [IP] or [USER]. Treat them as hidden for privacy, and say so in missing_context when it affects the verdict.
- Never invent details that are not in the log line.
"""

ACTION = (r"(block|disable|delete|reset|isolate|quarantine|kill|terminate|ban|remove|"
          r"shut ?down|restart|reboot|lock|revoke|wipe|patch|blacklist|rotate|uninstall)")


def _is_action(text):
    t = str(text).strip().lower()
    if re.match(r"(please\s+|then\s+|immediately\s+)?" + ACTION + r"\b", t):
        return True
    lead = r"\b(you should|you must|you need to|we recommend|i recommend|recommended to|go ahead and|immediately|asap)\b"
    return bool(re.search(lead + r".{0,50}\b" + ACTION + r"\b", t))


def _clean_checks(checks):
    if isinstance(checks, str):
        checks = [checks]
    safe, removed = [], []
    for c in checks or []:
        (removed if _is_action(c) else safe).append(c)
    return safe, removed


def _clean_highlights(items, line):
    out = []
    for h in items or []:
        h = str(h)
        if h and h in line and h not in out:
            out.append(h)
    return out[:5]


def mask(line):
    line = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "[IP]", line)
    line = re.sub(r"[\w.+-]+@[\w-]+\.[\w.-]+", "[EMAIL]", line)
    line = re.sub(r"\b(TargetUserName|SubjectUserName|user|name|userName)([=:\"]+)([^\s,\"}]+)", r"\1\2[USER]", line)
    line = re.sub(r"((?:Failed password|Accepted \w+) for )(invalid user )?(\S+)", r"\1\2[USER]", line)
    line = re.sub(r"(Invalid user )(\S+)", r"\1[USER]", line)
    line = re.sub(r"sudo:\s+(\S+)\s+:", "sudo: [USER] :", line)
    return line


def _call_model(user_text, temperature=0.2):
    if not KEY:
        return {"error": "Gemini API key is not configured. Add LLM_API_KEY or GEMINI_API_KEY "
                         "to Streamlit Cloud → App settings → Secrets, then reboot the app."}
    body = {
        "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
        "contents": [{"parts": [{"text": user_text}]}],
        "generationConfig": {"responseMimeType": "application/json", "temperature": temperature},
    }
    last_error = "unknown error"
    for model in [MODEL, BACKUP_MODEL]:
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
        for attempt in range(3):
            try:
                r = requests.post(url, headers={"Content-Type": "application/json", "x-goog-api-key": KEY},
                                  json=body, timeout=60)
                if r.status_code in (429, 500, 503):
                    last_error = f"API busy ({r.status_code})"
                    time.sleep(3 * (attempt + 1))
                    continue
                if r.status_code != 200:
                    last_error = f"API error {r.status_code}: {r.text[:200]}"
                    break
                parts = r.json()["candidates"][0]["content"]["parts"]
                text = "".join(p.get("text", "") for p in parts)
                text = text.replace("```json", "").replace("```", "").strip()
                data = json.loads(text)
                if isinstance(data, list) and data and isinstance(data[0], dict):
                    data = data[0]
                if not isinstance(data, dict):
                    last_error = "Model did not return a JSON object"
                    continue
                data["used_model"] = model
                return data
            except Exception as e:
                last_error = f"Something went wrong: {e}"
                time.sleep(2)
    return {"error": last_error}


def explain(log_line, hide=False, temperature=0.2):
    sent = mask(log_line) if hide else log_line
    start = time.time()
    ftype, facts = analyse(sent)

    user_text = "Detected log type: " + ftype + "\n"
    if facts:
        user_text += "VERIFIED FACTS from lookup tables:\n" + "\n".join("- " + f for f in facts) + "\n"
    user_text += "\nLog line:\n" + sent

    data = _call_model(user_text, temperature)
    if "error" in data:
        return data

    data["next_checks"], removed = _clean_checks(data.get("next_checks"))
    STATS["analyses"] += 1
    STATS["removed_actions"] += len(removed)

    if removed and len(data["next_checks"]) < 2:
        retry = _call_model(user_text + "\n\nIMPORTANT: your previous next_checks contained actions. "
                            "Return next_checks that are ONLY read-only investigation steps.", temperature)
        if "error" not in retry:
            safe2, removed2 = _clean_checks(retry.get("next_checks"))
            if len(safe2) >= len(data["next_checks"]):
                data = retry
                data["next_checks"] = safe2
                removed = removed + removed2
                data["guardrail_retried"] = True
                STATS["retries"] += 1
                STATS["removed_actions"] += len(removed2)

    data["removed_actions"] = removed
    data["highlights"] = _clean_highlights(data.get("highlights"), sent)
    data["sent_line"] = sent
    data["detected_type"] = ftype
    data["facts"] = facts
    data["seconds"] = round(time.time() - start, 1)
    return data


def explain_consistent(log_line, hide=False, n=3):
    runs = []
    for i in range(n):
        r = explain(log_line, hide, temperature=0.8 if i else 0.2)
        if "error" not in r:
            runs.append(r)
        time.sleep(1)
    if not runs:
        return {"error": "All consistency runs failed (API busy). Try again."}
    counts = Counter(r.get("verdict") for r in runs)
    verdict, votes = counts.most_common(1)[0]
    best = next(r for r in runs if r.get("verdict") == verdict)
    best["consistency"] = f"{votes}/{len(runs)} runs agreed on '{verdict}'"
    if votes < len(runs):
        best["confidence"] = "low"
        best["confidence_reason"] = "Repeated runs disagreed, so treat this verdict as uncertain."
    best["seconds"] = round(sum(r.get("seconds", 0) for r in runs), 1)
    return best


def explain_many(lines, hide=False, on_progress=None, delay=3):
    results = []
    for i, line in enumerate(lines):
        results.append((line, explain(line, hide)))
        if on_progress:
            on_progress((i + 1) / len(lines))
        time.sleep(delay)
    return results
