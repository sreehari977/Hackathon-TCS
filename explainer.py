import os, json, re, time, requests
from dotenv import load_dotenv

load_dotenv()


def _secret(name, default=None):
    """Read configuration from local environment or Streamlit Cloud secrets."""
    value = os.getenv(name)
    if value:
        return value
    try:
        import streamlit as st
        return st.secrets.get(name, default)
    except Exception:
        return default


MODEL = _secret("LLM_MODEL", "gemini-3.5-flash-lite")

SYSTEM_PROMPT = """You are a security log explainer for junior analysts.
You only EXPLAIN. You never take or recommend taking actions.

Reply with ONLY a JSON object with these keys:
- plain_english: 1-2 simple sentences, no jargon
- field_breakdown: list of {"field": "...", "meaning": "..."} for each cryptic part of the line
- verdict: exactly one of "likely_normal", "suspicious", "ambiguous"
- confidence: "low", "medium", or "high"
- why_normal: list of short reasons this could be harmless
- why_suspicious: list of short reasons this could be a problem
- what_would_change_this: list of facts that would flip the verdict
- missing_context: list of things a single line cannot tell us
- next_checks: 2-4 READ-ONLY investigation steps (look at, compare, search, review). Never block, disable, delete, reset, isolate or kill anything.

Rules:
- If the verdict depends on information NOT in the line (user role, normal hours, baseline, asset importance), use "ambiguous" and say exactly what is missing.
- Do not default to "suspicious" just to be safe. One failed login or one 403 alone is usually ambiguous.
- Use "suspicious" only when the line itself has strong signs (known attack patterns, clearly abnormal values).
- Use "likely_normal" only for routine events with no warning signs.
- Never invent details that are not in the log line.
"""

# Words that make a "next check" sound like an action. These get removed.
ACTION_WORDS = r"(block|disable|delete|reset|isolate|quarantine|kill|terminate|ban|remove|shut ?down|restart|lock|revoke|wipe|patch)"


def _clean_checks(checks):
    safe, removed = [], []
    for c in checks or []:
        if re.match(r"\s*" + ACTION_WORDS + r"\b", str(c), re.I):
            removed.append(c)
        else:
            safe.append(c)
    return safe, removed


def explain(log_line):
    key = _secret("LLM_API_KEY") or _secret("GEMINI_API_KEY")
    if not key:
        return {
            "error": "Gemini API key is not configured. Add LLM_API_KEY to "
                     "Streamlit Cloud → App settings → Secrets as LLM_API_KEY or GEMINI_API_KEY, "
                     "then reboot the app."
        }

    models = [MODEL, "gemini-3.8-flash"]  # backup model if the first is busy
    body = {
        "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
        "contents": [{"parts": [{"text": "Log line:\n" + log_line}]}],
        "generationConfig": {"responseMimeType": "application/json", "temperature": 0.2},
    }
    last_error = "unknown error"
    for model in models:
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
        for attempt in range(3):
            try:
                r = requests.post(
                    url,
                    headers={"Content-Type": "application/json", "x-goog-api-key": key},
                    json=body,
                    timeout=60,
                )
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
                data["next_checks"], data["removed_actions"] = _clean_checks(data.get("next_checks"))
                return data
            except Exception as e:
                last_error = f"Something went wrong: {e}"
                time.sleep(2)
    return {"error": last_error}
