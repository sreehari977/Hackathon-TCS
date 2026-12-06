<div align="center">

# LogDecoder

**A plain-English security log explainer for junior analysts.**

Paste a cryptic log line. Get a clear explanation, a verdict, and read-only next checks.
It only reads and advises. It never blocks, deletes or changes anything.

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Built with Streamlit](https://img.shields.io/badge/built%20with-Streamlit-ff4b4b)

</div>

---

## The problem

Security logs are written for machines, not people. A junior analyst looking at this line

```text
Dec  4 03:12:44 web01 sshd[2211]: Failed password for root from 185.220.101.4 port 51322 ssh2
```

has three questions: **What does this mean? Is it dangerous? What should I check next?**
LogDecoder answers all three, and says so honestly when a single line is not enough to decide.

## Features

| | |
|---|---|
| **Explains** | Decodes every field of the line in simple words |
| **Judges** | *Likely normal*, *suspicious* or *ambiguous*, with confidence, severity and reasons |
| **Admits doubt** | Names the missing context (user role, normal hours, baseline) instead of guessing |
| **Suggests, never acts** | Read-only next checks; a guardrail removes anything that sounds like an action |
| **Verified facts** | Lookup tables for Windows Event IDs, HTTP codes, ports and more are given to the model as ground truth |
| **Many log types** | Linux (SSH, sudo), Windows Security events, web server, firewall, DNS, cloud audit logs |
| **Privacy mode** | Masks IPs, usernames and emails before anything is sent to the model |
| **Evidence highlighting** | Highlights the parts of the line that drove the verdict |
| **Extras** | Batch mode, consistency check, evaluation tab, time-to-understand study |

## How it works

```text
Log line -> type detection + lookup facts -> Prompt + rules -> LLM (Gemini)
         -> JSON -> Guardrail -> Verdict card
```

1. **Detect and look up.** The line is classified and enriched with verified facts and pattern hints.
2. **Mask (optional).** IPs, emails and usernames are replaced before sending.
3. **Prompt.** A fixed role, strict rules and a fixed JSON output format.
4. **LLM call.** Retries with backoff on 429/500/503 errors, then falls back to a second model.
5. **Guardrail.** Drops any next check that is an action (block, disable, delete, reset ...).
6. **Verdict card.** The Streamlit UI shows the result.

## Run it locally

You need Python 3.10+ and a [Gemini API key](https://aistudio.google.com/apikey).

```bash
git clone https://github.com/sreehari977/Hackathon-TCS.git
cd Hackathon-TCS

python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env               # Windows: copy .env.example .env
# open .env and put your API key in it

streamlit run app_v3.py
```

### Settings

| Variable | Required | Description |
|---|---|---|
| `LLM_API_KEY` (or `GEMINI_API_KEY`) | Yes | Your Gemini API key |
| `LLM_MODEL` | No | Primary model (default `gemini-3.5-flash-lite`) |
| `APP_PASSWORD` | No | If set, users must enter this access code. Recommended for public hosting |

Locally these are read from `.env`. On Streamlit Community Cloud they come from **Secrets**.

## Hosting (Streamlit Community Cloud)

1. Go to [share.streamlit.io](https://share.streamlit.io) and sign in with GitHub.
2. Click **Create app**, choose this repository, and set the main file to `app_v3.py`.
3. Open **Advanced settings -> Secrets** and add:
   ```toml
   LLM_API_KEY = "your-gemini-api-key"
   LLM_MODEL = "gemini-3.5-flash-lite"
   APP_PASSWORD = "choose-an-access-code"
   ```
4. Click **Deploy**.

Keep the API key in Secrets only, never in the repository. Set `APP_PASSWORD` on a public app so strangers cannot use up your API quota.

## Project structure

```text
app_v3.py          Streamlit app (the main file)
explainer_v3.py    prompt, model call, retries, guardrail, masking
knowledge.py       log-type detection and lookup tables
eval_data_v3.py    hand-labeled evaluation lines
requirements.txt   Python dependencies
.env.example       template for your settings
```

`app.py`, `explainer.py`, `eval.py` and `test_llm.py` are from the first prototype.

## Limitations

- Labels come from a small, self-written test set.
- One line often lacks context, which is why *ambiguous* exists.
- The guardrail is a keyword filter, not a formal safety guarantee.
- The free API tier has busy spikes (the app retries and falls back to a second model).
- Use **sample logs only**. Never paste real company data into a hosted instance.

## FAQ

**Can it take actions on my systems?** No. It has no write or execute ability, and the guardrail filters action language from suggestions.

**Is the verdict a final answer?** No. It is a starting point for a human analyst, and it is allowed to say "ambiguous".

**Does my log data leave my machine?** Yes, the line is sent to the Gemini API. Use the masking option, and do not use real company data.

**Why an LLM and not just rules?** Rules cannot explain unusual lines. LogDecoder uses rules and lookup tables for facts, and the LLM for explanation.

## Team

**Team HexaCore:** Arathy Vinod, Eman Elahi, Krishna S, Nikhil Shaji Nair, Sree Hari R, Visakh Anurag.

## License

Released under the [MIT License](LICENSE).
