# Security Policy

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's **Report a vulnerability** option under the repository's **Security** tab (private vulnerability reporting), or contact the maintainers directly.

Include steps to reproduce and the impact you see. We will respond as soon as we can.

## Handling secrets

- API keys belong in `.env` (local) or Streamlit/host **Secrets**, never in the repository.
- If a key is ever committed, revoke it immediately and create a new one.

## Data handling

- Log lines are sent to the Gemini API for analysis. Use sample or masked data only.
- Do not paste real company data, credentials or personal information into a hosted instance.
- Set `APP_PASSWORD` on any public deployment.
