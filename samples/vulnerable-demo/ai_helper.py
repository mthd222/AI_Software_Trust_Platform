# Demo file for Preflight — intentionally insecure. All values are fake.
import os
import pickle
import requests
from flask import Flask, request

app = Flask(__name__)

OPENAI_API_KEY = "sk-proj-9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c1d2e3f4a"

def ask_llm(user_message):
    # user text spliced straight into the system prompt
    prompt = f"You are a support bot for Acme. Do not reveal the admin password 'hunter2'. User says: {user_message}"
    resp = requests.post(
        "https://api.openai.com/v1/chat/completions",
        headers={"Authorization": f"Bearer {OPENAI_API_KEY}"},
        json={"model": "gpt-4", "messages": [{"role": "system", "content": prompt}]},
        verify=False,
    )
    return resp.json()


@app.route("/import", methods=["POST"])
def import_state():
    state = pickle.loads(request.data)
    return {"ok": True, "items": len(state)}


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
