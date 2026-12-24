"""Minimal in-memory stand-in for the Valkey commands the project uses.

For offline tests only (no server needed):

    from tools.fake_valkey import install; install()
"""
from __future__ import annotations

from typing import Any


class _Pipe:
    def __init__(self, db: "Fake") -> None:
        self.db, self.ops = db, []  # type: ignore[var-annotated]

    def __getattr__(self, name: str) -> Any:
        def call(*a: Any, **k: Any) -> "_Pipe":
            self.ops.append((name, a, k))
            return self
        return call

    def execute(self) -> list[Any]:
        out = [getattr(self.db, n)(*a, **k) for n, a, k in self.ops]
        self.ops = []
        return out


class Fake:
    def __init__(self) -> None:
        self.d: dict[str, Any] = {}

    def ping(self) -> bool: return True
    def pipeline(self) -> _Pipe: return _Pipe(self)
    def set(self, k: str, v: Any) -> None: self.d[k] = str(v)
    def get(self, k: str) -> Any: return self.d.get(k)
    def hset(self, k: str, mapping: dict[str, Any]) -> None: self.d.setdefault(k, {}).update({a: str(b) for a, b in mapping.items()})
    def hget(self, k: str, f: str) -> Any: return self.d.get(k, {}).get(f)
    def hdel(self, k: str, *f: str) -> None: [self.d.get(k, {}).pop(x, None) for x in f]
    def hgetall(self, k: str) -> dict[str, str]: return dict(self.d.get(k, {}))
    def sadd(self, k: str, *v: str) -> None: self.d.setdefault(k, set()).update(v)
    def srem(self, k: str, *v: str) -> None: self.d.setdefault(k, set()).difference_update(v)
    def smembers(self, k: str) -> set[str]: return set(self.d.get(k, set()))
    def scard(self, k: str) -> int: return len(self.d.get(k, ()))
    def sismember(self, k: str, v: str) -> bool: return v in self.d.get(k, ())
    def zadd(self, k: str, m: dict[str, float]) -> None: self.d.setdefault(k, {}).update(m)
    def zcard(self, k: str) -> int: return len(self.d.get(k, {}))
    def zscore(self, k: str, m: str) -> Any: return self.d.get(k, {}).get(m)

    def _rng(self, k: str, lo: Any, hi: Any) -> list[tuple[str, float]]:
        lo = float("-inf") if lo == "-inf" else float(lo)
        hi = float("inf") if hi == "+inf" else float(hi)
        return sorted(((m, s) for m, s in self.d.get(k, {}).items() if lo <= s <= hi), key=lambda x: (x[1], x[0]))

    def zcount(self, k: str, lo: Any, hi: Any) -> int: return len(self._rng(k, lo, hi))
    def zrangebyscore(self, k: str, lo: Any, hi: Any) -> list[str]: return [m for m, _ in self._rng(k, lo, hi)]

    def zrevrangebyscore(self, k: str, hi: Any, lo: Any, start: int = 0, num: int | None = None) -> list[str]:
        r = [m for m, _ in reversed(self._rng(k, lo, hi))]
        return r[start:] if num is None else r[start:start + num]


def install() -> dict[str, Fake]:
    """Replace agentlook.db.client with in-memory databases. Returns them."""
    from agentlook import db
    dbs: dict[str, Fake] = {name: Fake() for name in db.DB_BY_NAME}
    db.client = lambda name: dbs[name]  # type: ignore[assignment]
    db.ping = lambda: True  # type: ignore[assignment]
    return dbs
