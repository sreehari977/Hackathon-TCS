import streamlit as st
import pandas as pd
import html, re, csv, os, time, statistics
import explainer_v3 as ex
from eval_data_v3 import DATA3

st.set_page_config(page_title="LogDecoder", page_icon="🔍", layout="centered")


def get_secret(name):
    v = os.getenv(name)
    if v:
        return v
    try:
        return st.secrets.get(name)
    except Exception:
        return None


if "history" not in st.session_state:
    st.session_state["history"] = []

with st.sidebar:
    st.header("LogDecoder")
    st.write("A plain-English security log explainer for junior analysts.")
    st.write("It only reads and advises. It never blocks, deletes or changes anything.")
    st.caption("Team Hexaforge")
    st.caption("Use sample logs only. Do not paste real company data.")
    with st.expander("Recent analyses"):
        if not st.session_state["history"]:
            st.write("Nothing yet.")
        for h in st.session_state["history"][-8:][::-1]:
            st.write(f"**{h['verdict']}** / {h['severity']} - {h['line'][:45]}...")

ACCESS = get_secret("APP_PASSWORD")
if ACCESS:
    pw = st.sidebar.text_input("Access code", type="password")
    if pw != ACCESS:
        st.title("LogDecoder")
        st.info("Enter the access code in the sidebar to use the tool.")
        st.stop()

st.title("LogDecoder")
st.info("Read-only tool: it explains log lines and suggests checks. It never takes any action.")

SAMPLES = {
    "SSH failed login": "Dec  4 03:12:44 web01 sshd[2211]: Failed password for root from 185.220.101.4 port 51322 ssh2",
    "Windows logon success": "EventID=4624 LogonType=3 TargetUserName=jsmith SourceIp=10.0.4.22 WorkstationName=FIN-LAP-07",
    "Web attack attempt": '203.0.113.9 - - [04/Dec/2026:10:15:32 +0000] "GET /admin/login.php?id=1%27%20OR%201=1-- HTTP/1.1" 403 512',
    "Single 403": '198.51.100.7 - - [04/Dec/2026:09:01:10 +0000] "GET /private/report.pdf HTTP/1.1" 403 220',
    "Firewall drop": "Dec 04 09:12:45 fw01 kernel: DROP IN=eth0 SRC=203.0.113.77 DST=10.0.0.5 PROTO=TCP SPT=44321 DPT=23 SYN",
    "Sudo to root": "Dec  4 02:11:09 web01 sudo: jsmith : TTY=pts/0 ; PWD=/home/jsmith ; USER=root ; COMMAND=/bin/bash",
    "DNS odd query": "Dec 04 03:41:55 dns01 named[991]: client 10.0.4.77#41022: query: a9f3k2j8x7q1z0w5m4n6b8v2c1x9z7l3k5j4h6g8f2d1s0a9.badzone.xyz IN TXT +",
    "Cloud: logging stopped": '{"eventSource":"cloudtrail.amazonaws.com","eventName":"StopLogging","sourceIPAddress":"198.51.100.88","userIdentity":{"userName":"temp-admin"}}',
}

VERDICT = {
    "likely_normal": ("#1b7f3b", "LIKELY NORMAL"),
    "suspicious": ("#c0392b", "SUSPICIOUS"),
    "ambiguous": ("#d68910", "AMBIGUOUS - NEEDS MORE CONTEXT"),
}
SEVERITY = {"low": "#1b7f3b", "medium": "#d68910", "high": "#c0392b"}
SEV_TEXT = {
    "low": "Low: probably routine. A glance is enough unless something else looks odd.",
    "medium": "Medium: worth a look when you have time.",
    "high": "High: deserves attention soon if the line is genuine.",
}
TIMING_FILE = "timing_log.csv"


def badge(text, color):
    return ("<span style='background:" + color + ";color:white;padding:6px 14px;border-radius:8px;"
            "font-weight:bold;margin-right:8px;display:inline-block'>" + text + "</span>")


def show_list(title, items):
    if items:
        st.markdown("**" + title + "**")
        for i in items:
            st.write("- " + str(i))


def highlight_html(line, frags):
    safe = html.escape(line)
    frags = sorted([html.escape(f) for f in frags if f], key=len, reverse=True)
    if frags:
        pattern = "|".join(re.escape(f) for f in frags)
        safe = re.sub(pattern, lambda m: "<mark style='background:#ffe08a;color:#000;padding:0 2px'>"
                      + m.group(0) + "</mark>", safe)
    return ("<div style='font-family:monospace;background:#1e1e1e;color:#ddd;padding:10px;"
            "border-radius:6px;word-break:break-all'>" + safe + "</div>")


def report_text(res):
    out = ["LogDecoder report", "",
           "Log line: " + str(res.get("sent_line", "")),
           "Verdict: " + str(res.get("verdict")) + " (confidence: " + str(res.get("confidence")) + ")",
           "Severity: " + str(res.get("severity")), "",
           "Plain English: " + str(res.get("plain_english", "")), ""]
    for title, key in [("Why it could be normal", "why_normal"), ("Why it could be suspicious", "why_suspicious"),
                       ("Missing context", "missing_context"), ("Next checks (read-only)", "next_checks")]:
        out.append(title + ":")
        out += ["- " + str(x) for x in res.get(key, [])]
        out.append("")
    return "\n".join(out)


def render(res, view):
    color, label = VERDICT.get(res.get("verdict"), ("#555555", "UNKNOWN"))
    sev = str(res.get("severity", "?")).lower()
    st.markdown(badge(label, color) + badge("SEVERITY: " + sev.upper(), SEVERITY.get(sev, "#555555")),
                unsafe_allow_html=True)
    st.caption(SEV_TEXT.get(sev, ""))
    st.caption("Confidence: " + str(res.get("confidence", "?")) + " - " + str(res.get("confidence_reason", "")))
    if res.get("consistency"):
        st.caption("Consistency check: " + res["consistency"])

    st.markdown("**Log line (highlighted parts drove the verdict)**")
    st.markdown(highlight_html(res.get("sent_line", ""), res.get("highlights", [])), unsafe_allow_html=True)

    st.subheader("In plain English")
    st.write(res.get("plain_english", ""))

    if view == "Detailed":
        st.caption("Detected log type: " + str(res.get("detected_type", "?")))
        if res.get("facts"):
            with st.expander("Verified facts from lookup tables"):
                for f in res["facts"]:
                    st.write("- " + f)
        with st.expander("What each part means", expanded=True):
            for f in res.get("field_breakdown", []):
                if isinstance(f, dict):
                    st.write("**" + str(f.get("field")) + "**: " + str(f.get("meaning")))
                else:
                    st.write("- " + str(f))
        c1, c2 = st.columns(2)
        with c1:
            show_list("Why it could be normal", res.get("why_normal"))
        with c2:
            show_list("Why it could be suspicious", res.get("why_suspicious"))
        show_list("What would change this verdict", res.get("what_would_change_this"))

    if view == "Detailed" or res.get("verdict") == "ambiguous":
        show_list("What this one line cannot tell us", res.get("missing_context"))

    show_list("Suggested next checks (read-only)", res.get("next_checks"))

    if res.get("removed_actions"):
        note = "Guardrail removed " + str(len(res["removed_actions"])) + " suggestion(s) that sounded like an action."
        if res.get("guardrail_retried"):
            note += " The model was asked again for read-only checks."
        st.caption(note)
    st.caption("Analysed in " + str(res.get("seconds")) + "s using " + str(res.get("used_model")))
    st.download_button("Download explanation (.txt)", report_text(res), file_name="explanation.txt")


def load_timing():
    if not os.path.exists(TIMING_FILE):
        return []
    with open(TIMING_FILE, newline="") as f:
        return list(csv.DictReader(f))


def save_timing(row):
    new = not os.path.exists(TIMING_FILE)
    with open(TIMING_FILE, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["volunteer", "mode", "seconds", "correct"])
        if new:
            w.writeheader()
        w.writerow(row)


tab1, tab2, tab3, tab4, tab5 = st.tabs(["Explain", "Batch", "Evaluation", "Time study", "How it works"])

# ---------------- Explain ----------------
with tab1:
    c1, c2 = st.columns(2)
    view = c1.radio("View", ["Simple", "Detailed"], horizontal=True)
    hide = c2.checkbox("Mask usernames and IPs before analysis")
    consistent = st.checkbox("Consistency check (runs 3 times, slower)")

    choice = st.selectbox("Try a sample (or type your own below)", ["(none)"] + list(SAMPLES.keys()))
    log = st.text_area("Paste a log line", value=SAMPLES.get(choice, ""), height=100)

    if st.button("Explain", type="primary"):
        if not log.strip():
            st.warning("Please paste a log line first.")
        else:
            with st.spinner("Analyzing..."):
                if consistent:
                    r = ex.explain_consistent(log.strip(), hide)
                else:
                    r = ex.explain(log.strip(), hide)
            st.session_state["res"] = r
            if "error" not in r:
                st.session_state["history"].append(
                    {"line": log.strip(), "verdict": r.get("verdict"), "severity": r.get("severity")})

    res = st.session_state.get("res")
    if res:
        if "error" in res:
            st.error(res["error"])
        else:
            render(res, view)

# ---------------- Batch ----------------
with tab2:
    st.write("Explain many log lines at once. One line per row.")
    up = st.file_uploader("Upload a .txt or .csv file", type=["txt", "csv"])
    pasted = st.text_area("...or paste lines here", height=120, key="batch_text")
    limit = st.slider("Maximum lines to process (protects the free API quota)", 1, 20, 10)
    bhide = st.checkbox("Mask usernames and IPs", key="batch_mask")

    if st.button("Run batch"):
        lines = []
        if up is not None:
            lines += up.read().decode("utf-8", errors="ignore").splitlines()
        lines += pasted.splitlines()
        lines = [l.strip() for l in lines if l.strip()][:limit]
        if not lines:
            st.warning("Add some log lines first.")
        else:
            bar = st.progress(0)
            out = ex.explain_many(lines, bhide, on_progress=bar.progress)
            rows = []
            for line, r in out:
                if "error" in r:
                    rows.append({"line": line[:80], "verdict": "error", "severity": "", "confidence": "",
                                 "summary": r["error"]})
                else:
                    rows.append({"line": line[:80], "verdict": r.get("verdict"), "severity": r.get("severity"),
                                 "confidence": r.get("confidence"), "summary": r.get("plain_english")})
            st.session_state["batch_rows"] = rows

    rows = st.session_state.get("batch_rows")
    if rows:
        df = pd.DataFrame(rows)
        st.dataframe(df)
        st.download_button("Download results (.csv)", df.to_csv(index=False), file_name="batch_results.csv")

# ---------------- Evaluation ----------------
with tab3:
    st.write("Runs all " + str(len(DATA3)) + " labeled lines and scores both the verdict and the explanation.")
    st.caption("Labels were written by our team. This takes 2-3 minutes because calls are spaced out.")
    if st.button("Run evaluation"):
        results = []
        bar = st.progress(0)
        for i, (line, label, kw) in enumerate(DATA3):
            r = ex.explain(line)
            got = r.get("verdict", "error")
            text = str(r.get("plain_english", "")) + " " + " ".join(
                str(f.get("meaning", "")) if isinstance(f, dict) else str(f) for f in r.get("field_breakdown", []))
            results.append({"#": i + 1, "expected": label, "got": got,
                            "verdict_ok": got == label,
                            "keyword_ok": kw.lower() in text.lower(),
                            "explanation_ok": False,
                            "line": line[:70]})
            bar.progress((i + 1) / len(DATA3))
            time.sleep(2)
        st.session_state["eval_rows"] = results
        st.session_state.pop("eval_editor", None)

    rows = st.session_state.get("eval_rows")
    if rows:
        n = len(rows)
        v_ok = sum(r["verdict_ok"] for r in rows)
        k_ok = sum(r["keyword_ok"] for r in rows)
        amb = [r for r in rows if r["expected"] == "ambiguous"]
        amb_ok = sum(r["verdict_ok"] for r in amb)
        m1, m2, m3 = st.columns(3)
        m1.metric("Verdict accuracy", f"{v_ok}/{n} ({100 * v_ok // n}%)")
        m2.metric("Ambiguity recall", f"{amb_ok}/{len(amb)}")
        m3.metric("Keyword check", f"{k_ok}/{n}")
        st.caption("The keyword check is a rough automatic test. For real explanation accuracy, read each "
                   "explanation in the Explain tab and tick the box below when it is correct.")
        edited = st.data_editor(pd.DataFrame(rows),
                                disabled=["#", "expected", "got", "verdict_ok", "keyword_ok", "line"],
                                key="eval_editor")
        human = int(edited["explanation_ok"].sum())
        st.metric("Explanation accuracy (human-checked)", f"{human}/{n}")
        if any(r["got"] == "error" for r in rows):
            st.warning("Some lines returned errors (API busy). Run again for a fair score.")

# ---------------- Time study ----------------
with tab4:
    st.write("Record how long a volunteer takes to understand a log line, with and without the tool.")
    name = st.text_input("Volunteer name")
    mode = st.radio("Condition", ["Without tool", "With tool"], horizontal=True)
    correct = st.radio("Was their one-line interpretation correct?", ["Yes", "No"], horizontal=True)

    b1, b2 = st.columns(2)
    if b1.button("Start timer"):
        st.session_state["t0"] = time.time()
        st.info("Timer running...")
    if b2.button("Stop and save"):
        if "t0" not in st.session_state:
            st.warning("Press Start timer first.")
        elif not name.strip():
            st.warning("Enter the volunteer name.")
        else:
            secs = round(time.time() - st.session_state.pop("t0"), 1)
            save_timing({"volunteer": name.strip(), "mode": mode, "seconds": secs, "correct": correct})
            st.success(f"Saved: {name} - {secs}s ({mode})")

    trows = load_timing()
    if trows:
        st.dataframe(pd.DataFrame(trows))
        for m in ["Without tool", "With tool"]:
            secs = [float(r["seconds"]) for r in trows if r["mode"] == m]
            right = [r for r in trows if r["mode"] == m and r["correct"] == "Yes"]
            if secs:
                st.write(f"**{m}:** median {statistics.median(secs):.1f}s over {len(secs)} trials, "
                         f"{len(right)}/{len(secs)} correct")

# ---------------- How it works ----------------
with tab5:
    st.subheader("Pipeline")
    st.markdown(
        "1. **Detect** the log type (Linux, Windows, web, firewall, DNS, cloud) with pattern rules.\n"
        "2. **Look up** verified facts: Event IDs, HTTP codes, ports, logon types, IP ranges, DNS record types.\n"
        "3. **Explain** with an AI model that gets the facts, the line and strict rules, and returns structured JSON.\n"
        "4. **Guardrail** removes any suggestion that sounds like an action, and asks again for read-only checks if needed.\n"
        "5. **Show** a verdict card with severity, highlighted evidence, and what is missing."
    )
    st.subheader("Safety")
    st.write("The tool has no ability to block, delete or change anything. It only reads text and returns advice.")
    st.write(f"This session: {ex.STATS['analyses']} analyses, {ex.STATS['removed_actions']} action-like "
             f"suggestions removed, {ex.STATS['retries']} guardrail retries.")
    st.subheader("Honest limits")
    st.markdown(
        "- A single log line often lacks context, which is why **ambiguous** exists.\n"
        "- Confidence is the model's own rating, not a calculated probability.\n"
        "- Test labels were written by our team, and the set is small.\n"
        "- Highlights are the model's picks, filtered to text that really appears in the line.\n"
        "- Masking hides clues such as private vs public IPs, so verdicts can become more ambiguous."
    )