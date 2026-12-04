# Contributing

Every change goes through an issue and a pull request, also the maintainer's:

1. Open an issue: what is wrong or missing, how to reproduce it, which camera and firmware.
2. Open a pull request against `main` whose description starts with `Fixes #<issue>`.
3. CI must be green (`cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings`,
   `cargo test --locked`). No changelog entry is required per pull request.
   Changes that come from someone else (a merged pull request, or an issue or report that led to
   the change) are credited as `(#N, thanks @handle)`.
4. Commits are signed; `main` only accepts signed commits and a linear history.
5. The maintainer merges fast-forward only, by pushing the green PR head to `main`, so your
   commits keep their hashes and signatures. The merge button is not used.

Changes to what is sent to the camera need evidence (a USB capture or a measured read-back),
not a guess. Tests never touch hardware.

Contributions written with AI assistance are welcome; say so in the pull request.
