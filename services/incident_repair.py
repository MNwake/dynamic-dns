"""Dry-run / apply repair for transient, stale, duplicate, and retired incidents."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def plan_repairs(storage: Any) -> dict[str, Any]:
    """Inspect DB and propose repairs without mutating (unless apply later)."""

    actions: list[dict[str, Any]] = []

    # Unconfirmed active endpoint incidents (no confirmed_down_at)
    for incident in storage.get_active_incidents():
        confirmed = None
        try:
            confirmed = incident["confirmed_down_at"]
        except (KeyError, IndexError):
            confirmed = None
        severity = None
        try:
            severity = incident["severity"]
        except (KeyError, IndexError):
            severity = None
        health = storage.get_endpoint_health(incident["endpoint_id"])
        state = (health["state"] if health else "UNKNOWN") or "UNKNOWN"
        if severity == "transient" or (
            not confirmed and state.upper() not in {"DOWN"}
        ):
            actions.append(
                {
                    "action": "close_unconfirmed_incident",
                    "incident_id": incident["id"],
                    "endpoint_id": incident["endpoint_id"],
                    "reason": "unconfirmed_or_transient",
                    "state": state,
                }
            )
        elif state.upper() == "HEALTHY" and incident["status"] == "active":
            actions.append(
                {
                    "action": "close_stale_incident",
                    "incident_id": incident["id"],
                    "endpoint_id": incident["endpoint_id"],
                    "reason": "endpoint_healthy_with_open_incident",
                    "state": state,
                }
            )

    # Duplicate active incidents per endpoint
    seen: dict[str, int] = {}
    for incident in storage.get_active_incidents():
        endpoint_id = incident["endpoint_id"]
        if endpoint_id in seen:
            actions.append(
                {
                    "action": "close_duplicate_incident",
                    "incident_id": incident["id"],
                    "endpoint_id": endpoint_id,
                    "keep_incident_id": seen[endpoint_id],
                    "reason": "duplicate_active",
                }
            )
        else:
            seen[endpoint_id] = int(incident["id"])

    # Retired endpoints with active incidents
    try:
        retired = storage.list_endpoints(include_retired=True)
        for row in retired:
            if row["retired_at"] is None:
                continue
            active = storage.get_active_incident(row["id"])
            if active is not None:
                actions.append(
                    {
                        "action": "close_retired_incident",
                        "incident_id": active["id"],
                        "endpoint_id": row["id"],
                        "reason": "retired_endpoint",
                    }
                )
    except Exception as error:  # noqa: BLE001
        logger.error("Retired endpoint scan failed: %s", error)

    # Systemd: open incidents with 0 unhealthy recent checks / healthy state
    try:
        if hasattr(storage, "list_systemd_states"):
            for row in storage.list_systemd_states():
                if not row["active_incident_id"]:
                    continue
                if not row["is_failed"] and (row["consecutive_unhealthy"] or 0) == 0:
                    actions.append(
                        {
                            "action": "close_stale_systemd_incident",
                            "incident_id": row["active_incident_id"],
                            "unit_name": row["unit_name"],
                            "reason": "zero_unhealthy_with_open_incident",
                        }
                    )
    except Exception as error:  # noqa: BLE001
        logger.debug("systemd repair scan skipped: %s", error)

    return {
        "generated_at": _utc_now().isoformat(),
        "action_count": len(actions),
        "actions": actions,
    }


def apply_repairs(storage: Any, plan: dict[str, Any], *, dry_run: bool) -> dict[str, Any]:
    applied: list[dict[str, Any]] = []
    now = _utc_now()
    for item in plan.get("actions") or []:
        result = dict(item)
        result["dry_run"] = dry_run
        if dry_run:
            applied.append(result)
            continue
        action = item["action"]
        try:
            if action in {
                "close_unconfirmed_incident",
                "close_stale_incident",
                "close_duplicate_incident",
                "close_retired_incident",
            }:
                storage.close_incident(
                    int(item["incident_id"]),
                    now,
                    close_reason=f"repaired:{item.get('reason')}",
                )
                result["status"] = "applied"
            elif action == "close_stale_systemd_incident":
                storage.close_systemd_incident(
                    int(item["incident_id"]),
                    now,
                    close_reason=f"repaired:{item.get('reason')}",
                )
                result["status"] = "applied"
            else:
                result["status"] = "skipped_unknown"
        except Exception as error:  # noqa: BLE001
            result["status"] = "error"
            result["error"] = str(error)
        applied.append(result)

    audit = {
        "generated_at": now.isoformat(),
        "dry_run": dry_run,
        "applied": applied,
        "applied_count": sum(1 for item in applied if item.get("status") == "applied"),
    }
    try:
        storage.record_repair_audit(
            "incident_repair", dry_run=dry_run, details=audit
        )
    except Exception as error:  # noqa: BLE001
        logger.error("Failed writing repair audit: %s", error)
    return audit


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Repair monitoring incidents (transient/stale/duplicate/retired). "
            "Default is dry-run; pass --apply to mutate."
        )
    )
    parser.add_argument(
        "--db",
        default="data/monitoring.db",
        help="Path to monitoring SQLite database",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Apply repairs (otherwise dry-run only)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print machine-readable JSON",
    )
    args = parser.parse_args(argv)

    from storage import SQLiteStorage

    db_path = Path(args.db)
    if not db_path.is_file():
        print(f"Database not found: {db_path}", file=sys.stderr)
        return 2

    storage = SQLiteStorage(db_path)
    try:
        plan = plan_repairs(storage)
        result = apply_repairs(storage, plan, dry_run=not args.apply)
        if args.json:
            print(json.dumps({"plan": plan, "result": result}, indent=2))
        else:
            mode = "APPLY" if args.apply else "DRY-RUN"
            print(f"Incident repair ({mode})")
            print(f"Proposed actions: {plan['action_count']}")
            for item in plan["actions"]:
                print(
                    f"  - {item['action']}: "
                    f"{item.get('endpoint_id') or item.get('unit_name')} "
                    f"incident={item.get('incident_id')} ({item.get('reason')})"
                )
            if args.apply:
                print(f"Applied: {result['applied_count']}")
            else:
                print("No changes made. Re-run with --apply to execute.")
        return 0
    finally:
        storage.close()


if __name__ == "__main__":
    raise SystemExit(main())
