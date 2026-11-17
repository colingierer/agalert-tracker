"""JSON state store: seen items, last run, last send, and full run history.

Swap this module out (e.g. for a value-history store) without touching
sources or the summary template.
"""
from __future__ import annotations

import json
import os

EMPTY = {"version": 1, "seen": {}, "runs": [], "last_run_utc": None, "last_send_date_et": None}


class Store:
    def __init__(self, path: str):
        self.path = path
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                self.data = json.load(f)
            for k, v in EMPTY.items():
                self.data.setdefault(k, json.loads(json.dumps(v)))
        else:
            self.data = json.loads(json.dumps(EMPTY))

    @property
    def last_run_utc(self):
        return self.data.get("last_run_utc")

    @property
    def last_send_date(self):
        return self.data.get("last_send_date_et")

    def label(self, records):
        """Label each record New or Previously reported (records from FAILED
        sources never reach here)."""
        for r in records:
            r.label = "Previously reported" if r.key in self.data["seen"] else "New"
        return records

    def record_run(self, run_utc: str, results, sent_date_et: str | None, send_result: str, delivered: bool):
        """Always append to run history. Only mark items as reported (and move
        the coverage window) when the summary was actually delivered, so a
        failed send re-reports the same items as New next time."""
        self.data["runs"].append({
            "run_utc": run_utc,
            "sources": {res.name: {"status": res.status, "reason": res.reason, "items": len(res.records),
                                   "new": sum(1 for r in res.records if r.label == "New")}
                        for res in results},
            "send_result": send_result,
            "delivered": delivered,
        })
        if not delivered:
            return
        for res in results:
            for r in res.records:
                seen = self.data["seen"].setdefault(r.key, {**r.to_dict(), "first_seen_utc": run_utc})
                seen["last_seen_utc"] = run_utc
                seen.pop("label", None)
        self.data["last_run_utc"] = run_utc
        if sent_date_et:
            self.data["last_send_date_et"] = sent_date_et

    def save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=2, sort_keys=False)
        os.replace(tmp, self.path)
