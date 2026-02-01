"""
Inspect SQLite and Redis and dump a snapshot to JSON.
"""
import json
import os
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

try:
    import redis  # type: ignore
except Exception:  # pragma: no cover
    redis = None

DB_PATH = Path(__file__).resolve().parents[1] / "soc_db.sqlite"
OUTPUT_PATH = Path(__file__).resolve().parents[1] / "storage_snapshot.json"


def sqlite_snapshot(db_path: Path) -> Dict[str, Any]:
    if not db_path.exists():
        return {"error": f"SQLite DB not found at {db_path}"}

    snapshot: Dict[str, Any] = {
        "path": str(db_path),
        "tables": [],
        "rows": {},
    }

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;")
        tables = [row[0] for row in cur.fetchall()]
        snapshot["tables"] = tables

        for table in tables:
            cur.execute(f"SELECT COUNT(*) AS count FROM {table};")
            count = cur.fetchone()["count"]
            cur.execute(f"SELECT * FROM {table} LIMIT 5;")
            rows = [dict(row) for row in cur.fetchall()]
            snapshot["rows"][table] = {
                "count": count,
                "sample": rows,
            }
    finally:
        conn.close()

    return snapshot


def redis_snapshot() -> Dict[str, Any]:
    if redis is None:
        return {"error": "redis package not installed"}

    url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    try:
        client = redis.Redis.from_url(url)
        client.ping()
    except Exception as exc:  # pragma: no cover
        return {"error": f"Redis unavailable: {exc}"}

    cursor = 0
    keys: List[str] = []
    while True:
        cursor, batch = client.scan(cursor=cursor, match="*", count=100)
        keys.extend([k.decode("utf-8") if isinstance(k, bytes) else k for k in batch])
        if cursor == 0:
            break

    entries: Dict[str, Any] = {}
    for key in keys[:50]:
        try:
            value_type = client.type(key).decode("utf-8")
        except Exception:
            value_type = "unknown"

        if value_type == "string":
            value = client.get(key)
        elif value_type == "hash":
            value = client.hgetall(key)
        elif value_type == "list":
            value = client.lrange(key, 0, 10)
        elif value_type == "set":
            value = list(client.smembers(key))
        elif value_type == "zset":
            value = client.zrange(key, 0, 10, withscores=True)
        else:
            value = None

        def _decode(obj):
            if isinstance(obj, dict):
                return { _decode(k): _decode(v) for k, v in obj.items() }
            if isinstance(obj, list):
                return [ _decode(i) for i in obj ]
            if isinstance(obj, tuple):
                return tuple(_decode(i) for i in obj)
            if isinstance(obj, bytes):
                return obj.decode("utf-8")
            return obj

        entries[key] = {
            "type": value_type,
            "value": _decode(value),
        }

    return {
        "url": url,
        "key_count": len(keys),
        "sample": entries,
    }


def main() -> None:
    snapshot = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "sqlite": sqlite_snapshot(DB_PATH),
        "redis": redis_snapshot(),
    }

    with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
        json.dump(snapshot, f, indent=2)

    print(f"Wrote snapshot to {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
