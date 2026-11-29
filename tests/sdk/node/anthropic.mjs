// Calls the gateway with the real @anthropic-ai/sdk. Base URL and key come from the env.
import Anthropic from "@anthropic-ai/sdk";

const client = new Anthropic();
const msg = await client.messages.create({
  model: "claude-test",
  max_tokens: 16,
  messages: [{ role: "user", content: "ping" }],
});
if (msg.content[0].text !== "pong") {
  throw new Error("unexpected message: " + JSON.stringify(msg));
}
console.log("ok");
