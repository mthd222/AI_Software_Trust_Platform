// Demo frontend for Preflight — intentionally insecure.
async function sendChat(userText) {
  const res = await fetch("https://api.openai.com/v1/chat/completions", {
    method: "POST",
    headers: { Authorization: "Bearer " + window.OPENAI_KEY },
    body: JSON.stringify({
      model: "gpt-4",
      messages: [{ role: "user", content: userText }],
    }),
  });
  const data = await res.json();
  // model output rendered as raw HTML
  document.getElementById("chat").innerHTML = data.choices[0].message.content;
}
