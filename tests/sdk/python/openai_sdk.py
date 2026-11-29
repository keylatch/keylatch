"""Calls the gateway with the real openai SDK. Base URL and key come from the env."""
from openai import OpenAI

client = OpenAI()
res = client.chat.completions.create(
    model="gpt-test",
    messages=[{"role": "user", "content": "ping"}],
)
assert res.choices[0].message.content == "pong", res
models = client.models.list()
assert models.data[0].id == "gpt-test", models
print("ok")
