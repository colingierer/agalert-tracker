# AgAlert Tracker v1.0

Daily security-update tracker. Checks official vendor sources, labels each
update **New** / **Previously reported** / **No change**, records failed
sources as **FAILED (reason)**, and emails a one-page PDF summary through
AgentMail.

| Source | Product / version | URL | Parser |
|---|---|---|---|
| Microsoft MSRC CVRF API | Windows 11 26H2 | `https://api.msrc.microsoft.com/cvrf/v3.0/updates` | `msrc_cvrf` |
| Apple security releases | iOS 27 (iPhone) | `https://support.apple.com/en-us/100100` | `apple_table` |
| Chrome Releases blog (Atom feed, "Stable updates" label) | Chrome Stable, desktop | `https://chromereleases.googleblog.com/feeds/posts/default/-/Stable%20updates` | `chrome_atom` |

All sources, recipients, and report header text live in `config.json`.

## Layout

```
config.json            sources, sender/recipients, blocked domains, header text, paths
main.py                orchestration and CLI
agalert/sources.py     fetch (timeout + 1 retry) and per-source parsers   <- swap for new sources
agalert/store.py       state.json: seen items, run history, last send date <- swap for a value-history store
agalert/summary.py     one-page PDF template + page-count enforcement      <- swap for a new report
agalert/mailer.py      AgentMail send + blocked-domain recipient check
agalert/runlog.py      run_log.jsonl (one JSON line per run)
.github/workflows/daily.yml
```

## How each source is parsed

- **MSRC:** sorts the bulletin list by `InitialReleaseDate` and opens the latest
  `months_back` monthly CVRF documents. It finds product IDs whose name starts
  with `product_match` (the OS itself, not add-ons such as codec extensions) and
  groups the affected CVEs by vendor-fix KB, giving **one record per KB**.
  Severity is the highest Microsoft-stated severity for that product. Release
  date is the release date of the bulletin where the KB fixes the most CVEs.
  Microsoft sometimes adds newer KBs to older CVEs after the fact, so the date
  is not taken from the oldest bulletin that lists the KB.
- **Apple:** parses the HTML table. Rows are not in date order, so they are
  filtered by `name_regex` and **sorted by release date in code**. Apple gives
  no severity, so it is always `Not stated`.
- **Chrome:** reads the Blogger Atom feed and keeps posts in the
  `Desktop Update` category titled `Stable Channel Update for Desktop`. Both
  point releases ("updated to X") and major promotions ("X Windows/Mac") are
  handled. Severity is the highest one listed in the post's security fixes,
  otherwise `Not stated`.

Fetched content is data only. Nothing fetched is executed, sent to a model,
or used to change config or recipients. All of it is escaped before going
into the PDF.

## Setup (local)

```bash
python -m venv .venv
.venv\Scripts\activate            # Windows  (source .venv/bin/activate on macOS/Linux)
pip install -r requirements.txt
```

Create `.env` in the project folder (it is git-ignored):

```
AGENTMAIL_API_KEY=your_key_here
```

## Running

```bash
python main.py --dry-run          # build out/alert-summary-YYYY-MM-DD.pdf; no send; state untouched
python main.py                    # fetch, build, send, save state.json + run_log.jsonl
python main.py --scheduled        # same, but skips before 7 a.m. ET or if already sent today (used by Actions)
python main.py --dry-run --scheduled --now 2026-11-19T14:27:00-05:00   # test the schedule checks
python main.py --dry-run --save --state out/test/state.json --log out/test/log.jsonl   # testing
python main.py --config other.json  # alternate config
```

Exit codes: `0` = sent, dry run, or skipped (already sent today, or before 7 a.m. ET);
`1` = send failed or PDF not one page; `2` = blocked recipient refused.

### Behaviors

- **Labels:** New (key never seen), Previously reported (seen in an earlier
  run), No change (a source that succeeded with nothing new).
- **FAILED:** timeout, `error (HTTP nnn)`, `blocked (HTTP 401/403/429/451)`,
  `no data found`, or `unparseable data`. Failed sources always appear in the
  header and in Source notes.
- **One page:** the PDF's page count is checked before every send. If it
  overflows, the lowest-priority rows are trimmed and the page ends with
  "N additional items; see source links." A PDF longer than one page is never
  sent.
- **Recipients:** any address on `jmu.edu` or `dukes.jmu.edu` (including
  subdomains) makes the program refuse the whole send.
- **Duplicates:** `state.json` stores `last_send_date_et`. A second real run
  on the same Eastern date skips the send. The AgentMail call also passes
  `idempotency_key=agalert-YYYY-MM-DD`.

## GitHub Actions schedule

Cron runs in UTC with no daylight-saving awareness. 7:00 a.m. Eastern is
**11:00 UTC during EDT** (March to November) and **12:00 UTC during EST**
(November to March). GitHub can also start scheduled jobs hours late or drop
them, especially at the top of the hour. So the workflow fires at :17 past
every hour from 11:00 to 16:00 UTC (`17 11-16 * * *`), which covers 7-11
a.m. ET all year. With `--scheduled`, the first run at or after 7:00 a.m. ET
on an Eastern date with nothing sent yet does the send. A late start still
sends; every other run skips. Each skip prints its reason, adds a notice to
the Actions run page and job summary, and writes a `skipped` line to
`run_log.jsonl`. Use **Run workflow** to send manually.

After every run, the workflow commits `state.json` and `run_log.jsonl` back
to the repo, so the next run compares against the last one instead of
labeling everything New. Each run's PDF is also uploaded as a workflow
artifact.

### Adding the API key secret

1. Open the repository on GitHub.
2. Go to **Settings > Secrets and variables > Actions**.
3. Click **New repository secret**.
4. Name: `AGENTMAIL_API_KEY`. Secret: your AgentMail API key. Click **Add secret**.
5. Go to **Settings > Actions > General > Workflow permissions**, select
   **Read and write permissions**, and click **Save**. The workflow needs this
   to commit `state.json`.
6. To test: **Actions > AgAlert daily summary > Run workflow**.

## Run log

`run_log.jsonl` gets one JSON line per run with the timestamp (UTC and ET);
each source's status, reason, attempts, item count, and new count; the
new/critical totals; page count; omitted count; and the send result
(`sent (<message id>)`, `dry run`, `send failed: ...`, `skipped`, or `refused`).
Runs that end without sending (`skipped`, `refused`) log a shorter line with
`trigger`, `result`, and a plain-language `reason`.
