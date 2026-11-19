"""AgAlert Tracker v1.0 - daily security update tracker.

Usage:
  python main.py                 fetch, label, build PDF, send, save state
  python main.py --dry-run       build the PDF only (no send, state untouched)
  python main.py --dry-run --save --state out/test/state.json   (testing)
  python main.py --scheduled     send only at/after the configured ET hour and
                                 only if nothing was sent yet today (ET date)
  python main.py --dry-run --scheduled --now 2026-11-19T14:27:00-05:00
                                 test the scheduling checks at a given time
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from dotenv import load_dotenv

from agalert import runlog
from agalert.mailer import RecipientBlocked, check_recipients, send_summary
from agalert.sources import check_source
from agalert.store import Store
from agalert.summary import build_summary, page_count, render_one_page


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="AgAlert Tracker v1.0")
    ap.add_argument("--config", default="config.json")
    ap.add_argument("--dry-run", action="store_true", help="build the PDF without sending")
    ap.add_argument("--save", action="store_true", help="with --dry-run: still save state and run log")
    ap.add_argument("--state", help="override state file path")
    ap.add_argument("--log", help="override run log path")
    ap.add_argument("--scheduled", action="store_true",
                    help="skip if before the configured ET send hour or already sent today (ET date)")
    ap.add_argument("--now", help="testing only, requires --dry-run: pretend the current time is this ISO "
                                  "datetime with offset, e.g. 2026-11-19T14:27:00-05:00")
    args = ap.parse_args(argv)
    if args.now and not args.dry_run:
        ap.error("--now is for testing and requires --dry-run")

    load_dotenv()  # local .env; in GitHub Actions the key comes from the environment
    with open(args.config, encoding="utf-8") as f:
        cfg = json.load(f)
    rep, paths = cfg["report"], cfg["paths"]
    tz = ZoneInfo(rep["timezone"])
    state_path = args.state or paths["state"]
    log_path = args.log or paths["run_log"]
    os.makedirs(paths["output_dir"], exist_ok=True)
    for p in (state_path, log_path):
        if os.path.dirname(p):
            os.makedirs(os.path.dirname(p), exist_ok=True)

    if args.now:
        now_utc = datetime.fromisoformat(args.now)
        if now_utc.tzinfo is None:
            ap.error("--now needs a UTC offset, e.g. 2026-11-19T07:05:00-05:00")
        now_utc = now_utc.astimezone(timezone.utc)
    else:
        now_utc = datetime.now(timezone.utc)
    now_et = now_utc.astimezone(tz)
    run_utc = now_utc.isoformat(timespec="seconds")
    today_et = now_et.strftime("%Y-%m-%d")
    send_hour = int(rep["send_hour_local"])
    trigger = "scheduled" if args.scheduled else "manual"
    write_log = not args.dry_run or args.save

    def not_sent(result: str, reason: str, code: int) -> int:
        """Report a run that ends without sending: console, Actions annotation +
        job summary, and the run log (unless this is an unsaved dry run)."""
        print(f"{result.upper()}: {reason}")
        actions_annotate("error" if code else "notice", f"AgAlert {result}", reason)
        if write_log:
            runlog.append(log_path, {
                "run_utc": run_utc, "run_et": now_et.isoformat(timespec="seconds"), "dry_run": args.dry_run,
                "trigger": trigger, "result": result, "reason": reason, "send_result": f"{result}: {reason}",
            })
        return code

    store = Store(state_path)
    if args.scheduled and now_et.hour < send_hour:
        return not_sent("skipped", f"too early: {now_et:%Y-%m-%d %H:%M} ET is before the "
                                   f"{send_hour}:00 ET send time; a later trigger today will send.", 0)
    # Once per Eastern date. Scheduled runs check this even in a dry run so the
    # scheduling logic can be tested; an unscheduled dry run is always a preview.
    if (args.scheduled or not args.dry_run) and store.last_send_date == today_et:
        return not_sent("skipped", f"already sent for {today_et} ET (state.json last_send_date_et); "
                                   f"not sending a duplicate. Run at {now_et:%H:%M} ET.", 0)

    # Validate recipients before doing any work (config only; never from fetched data).
    try:
        check_recipients(cfg["email"]["recipients"], cfg["email"].get("blocked_domains", []))
    except RecipientBlocked as exc:
        return not_sent("refused", str(exc), 2)

    results = []
    for src in cfg["sources"]:
        res = check_source(src, cfg.get("fetch", {}))
        store.label(res.records)
        results.append(res)
        print(f"  {res.name}: {res.status}{' (' + res.reason + ')' if res.reason else ''} "
              f"- {len(res.records)} items, {sum(r.label == 'New' for r in res.records)} new")

    since = datetime.fromisoformat(store.last_run_utc).astimezone(tz) if store.last_run_utc else None
    summary = build_summary(results, now_et, since)
    pdf, omitted = render_one_page(summary, rep)
    pages = page_count(pdf)
    pdf_path = os.path.join(paths["output_dir"], f"alert-summary-{today_et}.pdf")
    with open(pdf_path, "wb") as f:
        f.write(pdf)

    subject = f"[Alert Summary] {today_et} | {len(summary.new_items)} new | {len(summary.critical_items)} critical"
    body = (f"{summary.counts_line}\n"
            f"Top action: {summary.top_action}\n"
            f"Full summary is the attached PDF. {rep['verification_notice']}")
    print(f"PDF: {pdf_path} ({pages} page, {omitted} items omitted)")
    print(f"Subject: {subject}")

    sent_date = None
    if pages != 1:
        send_result = f"NOT SENT: PDF is {pages} pages"
    elif args.dry_run:
        send_result = "dry run (not sent)"
    else:
        try:
            msg_id = send_summary(cfg["email"], subject, body, pdf, os.path.basename(pdf_path),
                                  idempotency_key=f"agalert-{today_et}")
            send_result, sent_date = f"sent ({msg_id})", today_et
        except Exception as exc:  # status + API error body only; never headers or the key
            status = getattr(exc, "status_code", None)
            detail = getattr(exc, "body", None) or str(exc)
            send_result = f"send failed: {type(exc).__name__} (HTTP {status}): {str(detail)[:400]}"
    print(f"Send: {send_result}")
    if not send_result.startswith(("sent", "dry run")):
        actions_annotate("error", "AgAlert not sent", send_result)

    if not args.dry_run or args.save:
        store.record_run(run_utc, results, sent_date, send_result,
                         delivered=sent_date is not None or args.dry_run)
        store.save()
        runlog.append(log_path, {
            "run_utc": run_utc, "run_et": now_et.isoformat(timespec="seconds"), "dry_run": args.dry_run,
            "sources": [{"name": r.name, "status": r.status, "reason": r.reason, "attempts": r.attempts,
                         "items": len(r.records), "new": sum(x.label == "New" for x in r.records)} for r in results],
            "new": len(summary.new_items), "critical": len(summary.critical_items),
            "pages": pages, "omitted": omitted, "pdf": pdf_path, "send_result": send_result,
        })
    return 0 if send_result.startswith(("sent", "dry run")) else 1


def actions_annotate(level: str, title: str, message: str):
    """In GitHub Actions, surface a message as an annotation on the run page
    and in the job summary. Does nothing when run locally."""
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return
    one_line = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::{level} title={title}::{one_line}")
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as f:
            f.write(f"### {title}\n\n{message}\n")


if __name__ == "__main__":
    sys.exit(main())
