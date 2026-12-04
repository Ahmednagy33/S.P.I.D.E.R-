"""Safe parameterized negative-control fixture (must NOT trigger SQLi/Command Injection)."""
import json
import subprocess


def safe_lookup(cursor, user_id: int):
    return cursor.execute("SELECT id, email FROM users WHERE id = %s", (user_id,))


def safe_parse_and_ping(raw_json: str, allowed_host: str):
    payload = json.loads(raw_json)
    subprocess.run(["ping", "-c", "1", allowed_host], check=True)
    return payload
