from __future__ import annotations

import json
from typing import Any

import aiosqlite

from app.config import settings
from app.schemas import AnalyzeResponse, ScanSummaryItem


async def init_db() -> None:
    settings.database_path.parent.mkdir(parents=True, exist_ok=True)
    async with aiosqlite.connect(settings.database_path, timeout=10.0) as db:
        await db.execute("PRAGMA journal_mode=WAL;")
        await db.execute("PRAGMA busy_timeout=5000;")
        await db.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                scan_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                detected_mode TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                verdict TEXT NOT NULL,
                verdict_label TEXT NOT NULL,
                scam_archetype TEXT NOT NULL,
                preview TEXT NOT NULL,
                payload_json TEXT NOT NULL
            )
            """
        )
        await db.execute("CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC)")
        await db.commit()


async def save_scan(resp: AnalyzeResponse) -> None:
    preview = " ".join(resp.analyzed_text.split())[:140]
    payload = resp.model_dump_json()
    async with aiosqlite.connect(settings.database_path, timeout=10.0) as db:
        await db.execute("PRAGMA busy_timeout=5000;")
        await db.execute(
            """
            INSERT OR REPLACE INTO scans (
                scan_id, created_at, detected_mode, risk_score,
                verdict, verdict_label, scam_archetype, preview, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                resp.scan_id,
                resp.created_at,
                resp.detected_mode,
                resp.risk_score,
                resp.verdict,
                resp.verdict_label,
                resp.scam_archetype,
                preview,
                payload,
            ),
        )
        await db.commit()


async def list_scans(
    limit: int = 50,
    verdict_filter: str | None = None,
    query: str | None = None,
) -> tuple[list[ScanSummaryItem], dict[str, Any]]:
    async with aiosqlite.connect(settings.database_path) as db:
        db.row_factory = aiosqlite.Row
        clauses = []
        params: list[Any] = []
        if verdict_filter and verdict_filter != "all":
            clauses.append("verdict = ?")
            params.append(verdict_filter)
        if query:
            clauses.append("(preview LIKE ? OR scam_archetype LIKE ?)")
            like = f"%{query}%"
            params.extend([like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT scan_id, created_at, detected_mode, risk_score,
                   verdict, verdict_label, scam_archetype, preview
            FROM scans
            {where_sql}
            ORDER BY created_at DESC
            LIMIT ?
        """
        async with db.execute(sql, (*params, limit)) as cursor:
            rows = await cursor.fetchall()

        items = [
            ScanSummaryItem(
                scan_id=r["scan_id"],
                created_at=r["created_at"],
                detected_mode=r["detected_mode"],
                risk_score=r["risk_score"],
                verdict=r["verdict"],
                verdict_label=r["verdict_label"],
                scam_archetype=r["scam_archetype"],
                preview=r["preview"],
            )
            for r in rows
        ]

        # Aggregate telemetry across all stored scans
        async with db.execute(
            "SELECT verdict, risk_score, scam_archetype, detected_mode FROM scans"
        ) as stat_cur:
            all_rows = await stat_cur.fetchall()

        total = len(all_rows)
        high_or_critical = sum(1 for r in all_rows if r["verdict"] in {"high_risk", "critical"})
        suspicious_count = sum(1 for r in all_rows if r["verdict"] == "suspicious")
        safe_count = sum(1 for r in all_rows if r["verdict"] in {"safe", "low_risk"})
        avg_score = round(sum(r["risk_score"] for r in all_rows) / total, 1) if total else 0.0

        arch_counts: dict[str, int] = {}
        mode_counts: dict[str, int] = {}
        for r in all_rows:
            arch = r["scam_archetype"]
            arch_counts[arch] = arch_counts.get(arch, 0) + 1
            m = r["detected_mode"]
            mode_counts[m] = mode_counts.get(m, 0) + 1

        top_archetypes = sorted(
            [{"archetype": k, "count": v} for k, v in arch_counts.items()],
            key=lambda x: x["count"],
            reverse=True,
        )[:6]

        stats = {
            "total_scans": total,
            "high_risk_threats": high_or_critical,
            "suspicious_count": suspicious_count,
            "safe_or_low": safe_count,
            "average_risk_score": avg_score,
            "top_archetypes": top_archetypes,
            "by_mode": mode_counts,
        }
        return items, stats


async def get_scan(scan_id: str) -> AnalyzeResponse | None:
    async with aiosqlite.connect(settings.database_path) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT payload_json FROM scans WHERE scan_id = ?", (scan_id,)) as cur:
            row = await cur.fetchone()
            if not row:
                return None
            return AnalyzeResponse.model_validate(json.loads(row["payload_json"]))


async def delete_scan(scan_id: str) -> bool:
    async with aiosqlite.connect(settings.database_path) as db:
        cur = await db.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))
        await db.commit()
        return cur.rowcount > 0
