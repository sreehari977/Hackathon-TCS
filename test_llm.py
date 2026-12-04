import os, requests
from dotenv import load_dotenv

load_dotenv()
key = os.getenv("LLM_API_KEY")
model = os.getenv("LLM_MODEL")

url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
r = requests.post(
    url,
    headers={"Content-Type": "application/json", "x-goog-api-key": key},
    json={"contents": [{"parts": [{"text": "Say hello in one short sentence."}]}]},
    timeout=30,
)
print(r.status_code)
print(r.text[:500])