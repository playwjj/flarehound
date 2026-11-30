# Traffic composition

Every total FlareHound reports counts *all requests*. But what decides whether to act is what a wave of traffic is made of: how much actually reached the origin and the Worker, how much the cache absorbed, how much the firewall stopped, and how much is challenge pages and cache bookkeeping. A 30 % rise that is all 403s means *nothing to do*; a 30 % rise that is all uncached 200s means *the origin is taking it*. The composition facet splits the traffic by **edge status × cache status** into five rows, in the daily report, the alerts, the console and on the command line.

It adds no data source, no token and no write path, and it never acts on its own.

## Why not just count the 200s

A bare "200" bucket mixes three things and overstates real traffic:

1. **Challenge pages answer 200.** The managed-challenge page is served with edge status 200 on the requested URL, and its `/cdn-cgi/challenge-platform` files are 200 too. A blocked network's "200s" can be 100 % challenge furniture with no real page leaking through — read as a total, that looks like a leak.
2. **A Worker's cache bookkeeping is 200 too.** Cache API reads log 200 (hit) or 504 (miss), writes 204 — entries, not visitors (their user agent is empty). On Worker zones nearly all edge 504s are this bookkeeping, and part of the 200s.
3. **A cache hit is not load on the origin.** A page cache kept inside a Worker still costs a Worker call on a hit, but nothing on the origin: when such a cache goes live, requests can double while origin renders stay flat. The served-from-cache row and the reached-the-origin row must be apart.

## The five rows

| Row | Definition | What it means |
|---|---|---|
| **reached the origin** (`real`) | edge 200 with cache status `dynamic`, `miss`, `expired` or `bypass` | what the origin and the Worker actually built — origin load and rendering cost are this row |
| **served from cache** (`cached`) | edge 200 with cache status `hit`, `stale`, `updating` or `revalidated` | absorbed by a cache; no load on the origin (a cache inside a Worker still costs a Worker call) |
| **stopped at the wall** (`walled`) | edge 403 and 429 | blocks and rate limits; during a flood its share is how much the wall takes |
| **challenge round-trips** (`challenge`) | edge 200 on a path under `/cdn-cgi/` | challenge furniture — neither content nor a leak |
| **edge errors** (`error`) | edge 5xx, bookkeeping left out | a hint only: origin health is still the [origin errors](detection.md) line (`originResponseStatus`); this row is never shown as "origin errors" |

Everything else — redirects, 204, 404 and other 4xx, a 200 whose cache status is unrecognised — is **other**: listed apart in the details, not in the five rows. On a zone with Workers (`zones[].workers` set), requests **without a user agent** are the Worker's own cache bookkeeping: they are counted apart ("Worker bookkeeping") and are in no row's share — the same cleaning as the [rule simulator](simulator.md).

**Shares first.** FlareHound's counts are adaptive (about twice the dashboard's, see [calibration](archive.md#calibration)); a composition is a make-up, which holds across counting bases. Reports lead with shares and give counts second.

## Where the data comes from

- The same dataset as everything else (`httpRequestsAdaptiveGroups`), grouped by `edgeResponseStatus` and `cacheStatus`. Each window takes **2 queries** — requests outside `/cdn-cgi/`, and under it — and **3 on a Worker zone** (the empty-user-agent bookkeeping). The three parts are disjoint, so nothing is subtracted.
- **Archived raw, classified when shown.** Each hourly snapshot keeps the raw status × cache matrix (an aggregate — never individual requests). The rows above are applied when a report or page is rendered, so a revised classification re-reads history consistently, like [traffic by purpose](purpose.md).
- **Riding the hourly snapshot.** Rounds, `-backfill` and [gap repair](archive.md#automatic-gap-repair) record it with the hour — no extra collection schedule. Hours archived before v1.27 have no composition: they stay blank, nothing is back-filled into them or made up.

## Daily report

A conclusion line under the window when there is one to draw, and a section after the traffic numbers:

```
Traffic composition: the extra traffic is mostly knocking at the door — 69% was stopped at the wall, requests reaching the origin steady (-1.0%). Nothing to do.
…
Traffic composition (what the requests were; read the shares — counts are FlareHound's, about twice the dashboard's):
  reached the origin 6.6%, served from cache 20%, stopped at the wall 69%, challenge round-trips 3.9%, edge errors <0.1%
- reached the origin 6.6% (previous day 16%): 10,000 (flat). Answered 200 by the origin or the Worker, not from cache — …
- served from cache 20% (previous day 48%): 30,000 (flat). …
- stopped at the wall 69% (previous day 32%): 104,900 (5.2×). Blocked or rate limited (403 / 429)
- challenge round-trips 3.9% (previous day 3.2%): 6,000 (3.0×). …
- edge errors <0.1% (previous day 0%): 50 (new). …
- not in the five rows: other 0.7% (301 1,000; 1,000)
- Worker bookkeeping (requests without a user agent: the Worker's own cache reads and writes): 10,000, left out of every row
```

The conclusion uses the report's existing line, no new threshold:

- **Knocking at the door** — more requests than the day before, more than half of them stopped at the wall, and the origin row not up by `thresholds.dynamic_up_pct`.
- **The origin is doing more work** — the origin row up by `thresholds.dynamic_up_pct` or more (and at least `thresholds.min_count`).

The e-mail version adds the composition as a stacked bar. The day's composition is kept on the daily snapshot. 4–6 extra queries per report (the day and the day before).

## Alerts

- A **new network or user agent** in an alert carries what its requests were, in one sentence under its finding (or after its line when it is not among the first findings): `What it was: in this window 98.9% stopped at the wall (403 / 429); reached the origin 0.2%`. The watch used to look this up by hand. 2–3 queries per new source, at most 3 sources per alert.
- **Where it comes from** carries the zone's composition of the hour (from the archived hour, no extra query).

Wording only: no threshold, no state and no suggestion changes, and nothing here produces a block plan.

## Console

The zone home has a **What the requests were** card: the zone's requests stacked by row (bottom up: reached the origin, served from cache, challenge round-trips, stopped at the wall, edge errors, other).

- **48 h, by hour** or **30 days, by day** (a day sums its hours that have data).
- **Requests** (how high the flood) or **Shares** (how its make-up changed).
- The legend gives the newest point's shares; alerts, blocks and rule changes are ticks on the hourly view.
- Hours without a composition (before v1.27, a failed query, the host asleep) are **left blank — never interpolated**; the card says how many points have data.

In a surge, the colour that rises is what the surge is. Around a block, the before/after reads as "the wall band rose, the origin band did not move", not just "the total went down".

## Command line

```bash
flarehound composition                                # the zone, last 24 hours vs the 24 before
flarehound composition --date 2026-11-30 --asn 51396  # one network's slice of one day vs the day before
flarehound composition --hours 72 --path '/,/zh,/ja,/ko,/es,/fr,/de'
flarehound composition --ua 'Go-http-client/1.1'
```

`--hours` (1–168) or `--date` (a local day), `--asn`, `--ua` (exact), `--path` (comma-separated patterns, `*` wildcard, ORed). Read token only. Prints the five rows, other and the bookkeeping against the same window a day earlier.

## Plans

Only the two dimensions above are needed: Free zones get the same section, alert line and curve. On Free, `--asn` (and network alerts) are not available, as everywhere.

## `doctor`

Per zone: whether the newest archived hour carries the composition and how many of the last 7 days' archived hours do. Without it the feature is simply off for those hours — reports, alerts and the console behave as in v1.26.
