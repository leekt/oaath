---
"@oaath/automation": patch
"@oaath/automation-server": patch
---

A plan's runs page by run id. `runs(id, { after, limit })` takes the previous page's `next` as `after` and returns `{ runs, next }`, oldest `scheduledAt` first, for every kind of run. Before, `after` was a slot number: runs without a slot (setup, cancel, on-demand requests) came back on every page, and an on-demand plan with more than 100 runs could not be read whole. A cursor that names no run of the plan is refused as `page_invalid` (422).
