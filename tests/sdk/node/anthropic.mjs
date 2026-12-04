// Calls the gateway with the real @anthropic-ai/sdk. Base URL and key come from the env.
import Anthropic from "@anthropic-ai/sdk";

const client = new Anthropic();

// "stream" runs only the streaming case and prints how long the first token took.
if (process.argv[2] === "stream") {
  const t0 = Date.now();
  const stream = await client.messages.create({
    model: "claude-test",
    max_tokens: 16,
    messages: [{ role: "user", content: "ping" }],
    stream: true,
  });
  let text = "";
  let firstTokenMs = -1;
  for await (const event of stream) {
    if (event.type === "content_block_delta" && event.delta.type === "text_delta") {
      if (firstTokenMs < 0) firstTokenMs = Date.now() - t0;
      text += event.delta.text;
    }
  }
  if (text !== "pong") {
    throw new Error("unexpected streamed text: " + JSON.stringify(text));
  }
  console.log("first_token_ms=" + firstTokenMs);
  console.log("total_ms=" + (Date.now() - t0));
  process.exit(0);
}
const msg = await client.messages.create({
  model: "claude-test",
  max_tokens: 16,
  messages: [{ role: "user", content: "ping" }],
});
if (msg.content[0].text !== "pong") {
  throw new Error("unexpected message: " + JSON.stringify(msg));
}
console.log("ok");
