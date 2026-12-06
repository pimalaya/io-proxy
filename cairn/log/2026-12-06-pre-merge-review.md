---
cairn: log
change: pre-merge-review
landed: 2026-12-06
---

# Pre-merge review fixes

The coherence review of 2026-12-06 before the v1.0.0 merge. Errors are written by hand (crate-008), thiserror dropped, every message and source chain as before; `ProxyClientError` forwards both through one private `inner`, which also compiles with neither protocol feature. The packaging spec words io-free's git pin for after the merge, until io-free v1.0.0 is published. The live proxy-tests task of coroutine-v2 is ticked: the CI job passed on 14c92a2, which the coroutine-v2 log of the same day still lists as open. A test doc names 0.3.0 instead of master, the CHANGELOG folds the io-free dependency into the port entry, and the MSRV is the family's 1.92.

Capabilities moved: packaging ("Feature layering").

Verified: 56 unit tests, the client doctest, and clippy over the feature combinations, all clean.
