---
"@oaath/automation": patch
"@oaath/automation-server": patch
---

An on-demand plan's `validFor` counts from the start of its authorization, not its creation, so time spent as a draft costs none of it. Its terms carry `validFor` in place of `startAt` and `endAt`; read the end from the plan's `permission.validUntil`. `planEnd` takes scheduled terms only. A draft on-demand plan no longer expires, and a declined authorization clears the plan's `permission`.
