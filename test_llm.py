from dotenv import load_dotenv
import litellm

load_dotenv()

resp = litellm.completion(
    model="anthropic/claude-haiku-5-5",
    messages=[{"role": "user", "content": "Reply with exactly: pong"}],
    timeout=30,
    num_retries=4,
)
print(resp.choices[0].message.content)