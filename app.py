import streamlit as st
from explainer import explain

st.set_page_config(page_title="Log Line Explainer", layout="centered")

st.title("Log Line Explainer")
st.info("Read-only tool: it explains log lines and suggests checks. It never takes any action.")

SAMPLES = {
    "SSH failed login": "Dec  4 03:12:44 web01 sshd[2211]: Failed password for root from 185.220.101.4 port 51322 ssh2",
    "Windows logon success": "EventID=4624 LogonType=3 TargetUserName=jsmith SourceIp=10.0.4.22 WorkstationName=FIN-LAP-07",
    "Web request": '203.0.113.9 - - [04/Dec/2026:10:15:32 +0000] "GET /admin/login.php?id=1%27%20OR%201=1-- HTTP/1.1" 403 512',
    "Single 403": '198.51.100.7 - - [04/Dec/2026:09:01:10 +0000] "GET /private/report.pdf HTTP/1.1" 403 220',
}

choice = st.selectbox("Try a sample (or type your own below)", ["(none)"] + list(SAMPLES.keys()))
default_text = SAMPLES.get(choice, "")
log = st.text_area("Paste a log line", value=default_text, height=100)

COLORS = {
    "likely_normal": ("#1b7f3b", "LIKELY NORMAL"),
    "suspicious": ("#c0392b", "SUSPICIOUS"),
    "ambiguous": ("#d68910", "AMBIGUOUS - NEEDS MORE CONTEXT"),
}


def show_list(title, items):
    if items:
        st.markdown("**" + title + "**")
        for i in items:
            st.write("- " + str(i))


if st.button("Explain", type="primary"):
    if not log.strip():
        st.warning("Please paste a log line first.")
    else:
        with st.spinner("Analyzing..."):
            res = explain(log.strip())

        if "error" in res:
            st.error(res["error"])
        else:
            color, label = COLORS.get(res.get("verdict"), ("#555555", "UNKNOWN"))
            st.markdown(
                "<div style='background:" + color + ";color:white;padding:10px 16px;"
                "border-radius:8px;font-weight:bold;font-size:18px'>"
                + label + " &nbsp; (confidence: " + str(res.get("confidence", "?")) + ")</div>",
                unsafe_allow_html=True,
            )
            st.subheader("In plain English")
            st.write(res.get("plain_english", ""))

            with st.expander("What each part means", expanded=True):
                for f in res.get("field_breakdown", []):
                    st.write("**" + str(f.get("field")) + "**: " + str(f.get("meaning")))

            col1, col2 = st.columns(2)
            with col1:
                show_list("Why it could be normal", res.get("why_normal"))
            with col2:
                show_list("Why it could be suspicious", res.get("why_suspicious"))

            show_list("What would change this verdict", res.get("what_would_change_this"))
            show_list("What this one line cannot tell us", res.get("missing_context"))
            show_list("Suggested next checks (read-only)", res.get("next_checks"))

            if res.get("removed_actions"):
                st.caption("Guardrail removed " + str(len(res["removed_actions"])) + " suggestion(s) that sounded like an action.")