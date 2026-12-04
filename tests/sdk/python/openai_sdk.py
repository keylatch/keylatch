"""Calls the gateway with the real openai SDK. Base URL and key come from the env."""
import sys
import time

from openai import OpenAI

client = OpenAI()

# "stream" runs only the streaming case and prints how long the first token took.
if len(sys.argv) > 1 and sys.argv[1] == "stream":
    t0 = time.monotonic()
    stream = client.chat.completions.create(
        model="gpt-test",
        messages=[{"role": "user", "content": "ping"}],
        stream=True,
    )
    text = ""
    first_token_ms = -1
    for chunk in stream:
        delta = chunk.choices[0].delta.content or "" if chunk.choices else ""
        if delta and first_token_ms < 0:
            first_token_ms = int((time.monotonic() - t0) * 1000)
        text += delta
    assert text == "pong", text
    print(f"first_token_ms={first_token_ms}")
    print(f"total_ms={int((time.monotonic() - t0) * 1000)}")
    sys.exit(0)

res = client.chat.completions.create(
    model="gpt-test",
    messages=[{"role": "user", "content": "ping"}],
)
assert res.choices[0].message.content == "pong", res
models = client.models.list()
assert models.data[0].id == "gpt-test", models
print("ok")
