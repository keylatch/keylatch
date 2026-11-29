// Calls the gateway with the real openai SDK. Base URL and key come from the env.
import OpenAI from "openai";

const client = new OpenAI();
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
