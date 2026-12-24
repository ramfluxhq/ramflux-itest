<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (c) 2026 Sylvode LLC -->

# Changelog

## Unreleased

- Bump GitHub Actions workflows and compatible Cargo minor/patch dependencies, pin `rustls` to `0.23.46`, and target Dependabot PRs to `next`.

- Read protocol fixtures from the pinned product package resolved by offline Cargo metadata,
  independently of sibling checkouts.

- Upgrade Ed25519 to dalek 3 and pin the eight product dependencies to the matching
  crypto graph while preserving the frozen integration-node signature bytes.
