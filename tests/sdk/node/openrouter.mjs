// Calls the gateway's openrouter mount with the real openai SDK, the way
// OpenRouter documents it: base URL and key come from the OPENROUTER_* env.
import OpenAI from "openai";

const client = new OpenAI({
  baseURL: process.env.OPENROUTER_BASE_URL,
  apiKey: process.env.OPENROUTER_API_KEY,
});

// "stream" runs only the streaming case and prints how long the first token took.
if (process.argv[2] === "stream") {
  const t0 = Date.now();
  const stream = await client.chat.completions.create({
    model: "gpt-test",
    messages: [{ role: "user", content: "ping" }],
    stream: true,
  });
  let text = "";
  let firstTokenMs = -1;
  for await (const chunk of stream) {
    const delta = chunk.choices[0]?.delta?.content ?? "";
    if (delta && firstTokenMs < 0) firstTokenMs = Date.now() - t0;
    text += delta;
  }
  if (text !== "pong") {
    throw new Error("unexpected streamed text: " + JSON.stringify(text));
  }
  console.log("first_token_ms=" + firstTokenMs);
  console.log("total_ms=" + (Date.now() - t0));
  process.exit(0);
}
const res = await client.chat.completions.create({
  model: "gpt-test",
  messages: [{ role: "user", content: "ping" }],
});
if (res.choices[0].message.content !== "pong") {
  throw new Error("unexpected completion: " + JSON.stringify(res));
}
const models = await client.models.list();
if (models.data[0].id !== "gpt-test") {
  throw new Error("unexpected models: " + JSON.stringify(models));
}
console.log("ok");
