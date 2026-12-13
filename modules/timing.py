"""Tiny stage timer used to report per-stage processing time (milliseconds)."""
import time
from contextlib import contextmanager


class StageTimer:
    def __init__(self):
        self.stages_ms: dict[str, float] = {}
        self._t0 = time.perf_counter()

    @contextmanager
    def stage(self, name: str):
        start = time.perf_counter()
        try:
            yield
        finally:
            self.stages_ms[name] = self.stages_ms.get(name, 0.0) + (time.perf_counter() - start) * 1000.0

    def add(self, name: str, ms: float):
        self.stages_ms[name] = self.stages_ms.get(name, 0.0) + ms

    def total_ms(self) -> float:
        return (time.perf_counter() - self._t0) * 1000.0

    def as_dict(self) -> dict:
        out = {k: round(v, 2) for k, v in self.stages_ms.items()}
        out["total_ms"] = round(self.total_ms(), 2)
        return out
