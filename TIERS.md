# Red Peak Compliance Pack

**Product proposal · Checkout closed · No subscriptions available**

A release manager needs to answer three questions after a model mirror disappears.
Which exact files shipped, who approved the baseline, and which releases still
depend on it? The free CLI records the first answer. The proposed pack adds
team review and release history.

| Plan | Monthly price | Proposed scope |
| --- | ---: | --- |
| WeightLock | $0 | Unlimited local locks, verification, airgap checks, GitHub Action and Markdown receipts. Available in this distribution. |
| Team | $49 | Up to 5 reviewers and 10 repositories. Shared baseline history, license allowlists, change summaries and approval exports. |
| Scale | $199 | Up to 25 reviewers and 100 repositories. Team features plus two-person approval, signed evidence bundles, expiry reminders and cross-repository model lookup. |

## Proposed review flow

1. Import a reviewed lockfile and a release reference. Keep weights inside the
   customer environment. Preview file names and source metadata before sharing.
2. Compare candidate and approved inventories. Highlight changed bytes, added
   files, license changes and failed airgap checks separately.
3. Record a decision against the exact receipt digest. Require fresh review
   after any digest change. Preserve previous decisions and exception expiry.
4. Export a portable evidence bundle with lockfiles, verification results,
   policy version, release references and approval dates. Include offline
   signature verification instructions for Scale.

## Acceptance criteria before paid release

- Changing a single approved byte invalidates reuse of the old decision.
- An expired exception blocks the affected release until reviewed.
- An auditor can retrieve the release record with the upstream mirror offline.
- The free CLI works without a key, subscription, tracking or hosted service.
- Review materials describe evidence and limitations without claiming legal
  certification. Paid features and pricing remain proposals until released.
