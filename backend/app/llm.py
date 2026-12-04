"""One provider interface (design.md §5). Constrained output + Pydantic validation; the
model never executes anything. A cross-process file lock serializes inference on one host."""
import fcntl
import time
from contextlib import contextmanager
from typing import Protocol, TypeVar

import httpx
from pydantic import BaseModel, ValidationError

from .config import settings

T = TypeVar("T", bound=BaseModel)


class ModelUnavailable(Exception):
    pass


class Provider(Protocol):
    def generate(self, schema: type[T], messages: list[dict], deadline_s: float = 120) -> T: ...
    def embed(self, texts: list[str], deadline_s: float = 60) -> list[list[float]]: ...
    def health(self) -> dict: ...


@contextmanager
def inference_lease(timeout_s: float = 300):
    """Process-wide lease so several workers don't fight over one Ollama/GPU."""
    f = open(settings.inference_lock, "a")
    start = time.monotonic()
    while True:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if time.monotonic() - start > timeout_s:
                f.close()
                raise ModelUnavailable("inference lease timeout") from None
            time.sleep(0.2)
    try:
        yield
    finally:
        fcntl.flock(f, fcntl.LOCK_UN)
        f.close()


class OllamaProvider:
    def __init__(self, base_url=None, model=None, embed_model=None, client: httpx.Client | None = None):
        self.base = (base_url or settings.ollama_url).rstrip("/")
        self.model = model or settings.ollama_model
        self.embed_model = embed_model or settings.ollama_embed_model
        self.client = client or httpx.Client()
        self.last: dict = {}  # model, latency - recorded with each decision

    def generate(self, schema, messages, deadline_s=120):
        last_err = None
        self.last_attempts = 0
        for _ in range(3):  # initial call + at most 2 schema retries (plan1.md §6, agent.md §5)
            self.last_attempts += 1
            with inference_lease():
                t0 = time.monotonic()
                try:
                    r = self.client.post(f"{self.base}/api/chat", timeout=max(deadline_s, settings.ollama_min_timeout_s), json={
                        "model": self.model, "messages": messages, "stream": False,
                        "format": schema.model_json_schema(), "options": {"temperature": 0, "num_ctx": 4096, "num_predict": 1024}})
                    r.raise_for_status()
                except httpx.HTTPError as e:
                    raise ModelUnavailable(type(e).__name__) from None
                self.last = {"model": self.model, "latency_s": round(time.monotonic() - t0, 2),
                             "attempts": self.last_attempts}
            try:
                return schema.model_validate_json(r.json()["message"]["content"])
            except (ValidationError, KeyError, ValueError) as e:
                last_err = e
        raise ModelUnavailable(f"invalid structured output: {type(last_err).__name__}")

    def embed(self, texts, deadline_s=60):
        with inference_lease():
            try:
                r = self.client.post(f"{self.base}/api/embed", timeout=deadline_s,
                                     json={"model": self.embed_model, "input": texts})
                r.raise_for_status()
            except httpx.HTTPError as e:
                raise ModelUnavailable(type(e).__name__) from None
        return r.json()["embeddings"]

    def health(self):
        try:
            r = self.client.get(f"{self.base}/api/tags", timeout=5)
            r.raise_for_status()
            return {"ok": True, "models": [m["name"] for m in r.json().get("models", [])]}
        except httpx.HTTPError as e:
            return {"ok": False, "error": type(e).__name__}
