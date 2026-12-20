// Test cases for .semgrep/llm-rules.yml (`semgrep --test --config .semgrep/llm-rules.yml .semgrep/llm-rules.js`).
// Deliberately vulnerable: never run this file.
import OpenAI from "openai";
import DOMPurify from "dompurify";

const client = new OpenAI();

async function showAnswer(question) {
  const resp = await client.chat.completions.create({ model: "gpt-5", messages: [{ role: "user", content: question }] });
  const answer = resp.choices[0].message.content;
  const box = document.getElementById("answer");
  // ruleid: llm-output-to-html-js
  box.innerHTML = answer;
  // ruleid: llm-output-to-html-js
  box.insertAdjacentHTML("beforeend", answer);
  // ok: llm-output-to-html-js
  box.innerHTML = DOMPurify.sanitize(answer);
  // ok: llm-output-to-html-js
  box.textContent = answer;
}
