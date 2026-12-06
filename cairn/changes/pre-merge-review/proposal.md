---
cairn: change
id: pre-merge-review
status: landed
created: 2026-12-06
---

# Pre-merge review fixes

## Why

The coherence review of 2026-12-06, run before `coroutine-v2` is squash-merged and released as v1.0.0, found in this crate: cairn/spec/packaging.md naming the `coroutine-v2` branch as io-free's pin, false once merged; the coroutine-v2 task of the CI proxy-tests run left open though the job passed on 14c92a2; a test doc naming "master"; and a CHANGELOG entry filing "Added a dependency on io-free" under Changed. The owner ruled the same day that errors are written by hand in every crate (crate-008) and that the family has one MSRV, 1.92.

## What

- Every error written by hand, thiserror dropped; the messages, variants, `From` impls and source chains unchanged (the `Net` variants already said their own level).
- cairn/spec/packaging.md: io-free is taken "by a `[patch.crates-io]` git pin" until io-free v1.0.0 is published.
- coroutine-v2 tasks.md: the live proxy-tests task ticked with the run on 14c92a2.
- src/http/connect.rs: `head_bound_is_exact` names 0.3.0's bound, not master's.
- CHANGELOG: the io-free dependency folded into the port entry; thiserror dropped; MSRV 1.92.

Consumers: none change.
