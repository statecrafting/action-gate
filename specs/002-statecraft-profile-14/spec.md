---
id: "002-statecraft-profile-14"
title: "Adopt Statecraft profile revision 14 with the ordinary Rust code gate"
status: approved
implementation: complete
created: "2026-10-02"
summary: >
  Authorizes the narrow migration from Statecraft github-actions-rust
  revision 13 to revision 14 after the spec-spine 0.28.0 bridge and pin
  sequence. Action Gate keeps its exact engine pin, ordinary Rust code gate
  and all-features job. The managed authority files are regenerated
  by the revision 14 producer using the retained setup parameters.
amends:
  - "001-secret-detector-parity"
depends_on:
  - "001-secret-detector-parity"
establishes:
  - "deny.toml"
refines:
  - aspect: "exact-governance-engine-pin"
    unit: "spec-spine.toml"
  - aspect: "supply-chain-policy-hashed-input"
    unit: "spec-spine.toml"
  - aspect: "current-profile-revision"
    unit:
      kind: section
      file: "AGENTS.md"
      anchor: "continuous-integration"
obligations:
  - id: "R-1"
    kind: requirement
    text: "Profile revision 14 replaces revision 13 while the exact spec-spine 0.28.0 pin, ordinary Rust code gate and required specialized jobs remain in force."
    anchor: "3-migration-contract"
---

# 002: Statecraft profile revision 14

## 1. Purpose

The owner approved Statecraft's external-code applicability proposal and
continued revision 14 fleet rollout on 2026-10-02. This spec records only
Action Gate's corresponding migration consent. It amends the revision 13 binding
in spec 001's engine upgrade record without rewriting that approved history.
No Action Gate product behavior or acceptance authority is added.

## 2. Territory

This amendment owns no product code and grants no implementation claim.
It changes the adopted setup-profile requirement only. Existing owning specs,
workspace boundaries and specialized verification acceptance remain unchanged.

## 3. Migration contract

After the revision 13 bridge and spec-spine pin PRs have merged, regenerate
managed setup artifacts with the released Statecraft github-actions-rust
revision 14 producer. The exact spec-spine pin remains `=0.28.0`.

Action Gate selects the ordinary Rust code gate, not the externally supplied code
lane. Preserve existing setup parameters and the required reusable all-features
job. That job, ordinary code and governance must still pass through the
required `ci-gate`; cancellation, failure and an unexpected skip do not pass.
Keep the owner Environment approval path and existing secret references.

The renderer's profile revision and identity are recorded in the managed
policy and environment declaration. Record the concrete producer identity and
local and hosted verification in the migration PR. Managed files are produced
through reviewed plan and apply, never hand-edited. The old `.tooling` ignore
and resolver exclusion remain alongside `.bin` during this transition.

## 4. Acceptance criteria

- The committed managed profile declares revision 14 and agrees with the
  recorded renderer identity.
- The exact engine pin stays 0.28.0 and the ordinary Rust code job remains
  required with the all-features job.
- Local governance, postcommit coupling and every required hosted check pass
  for the integration candidate before merge.
- No unrelated product code, trust root, secret value, spec lifecycle or
  branch-protection rule is changed by the rendered migration.

## 5. Approval basis

Owner consent is the explicit approval of Statecraft proposal 032 and the
continuing revision 14 fleet rollout on 2026-10-02. This spec grants only that
scoped migration. The ratification PR left implementation pending. The separate migration
candidate records the scoped implementation and must pass its declared local
and hosted acceptance before merge.

## 6. Implementation record

The migration candidate uses Statecraft producer commit
`b7e44d7187c9720c5252c897eb3c717d3c2409ca`, qualified by its normal PR and
merge-group checks. The frozen renderer SHA-256 is
`916d9c4044a8420cf400103a2373e6a10f1be65881dacfa816b944f574a01d98`.
The rendered profile is revision 14 with identity
`9eb589951883f6a94ad174678b50a683982915ac463e0782cfc0efbab8c960c9`.

The reviewed setup plan identity is
`9677b8b00630c92c68e2950d13a495b6ba01ea1d88a3e286aca85464230c346e`.
It retains the recorded setup parameters, ordinary Rust code gate and
required specialized jobs. The exact spec-spine pin remains `=0.28.0`, and
the reviewer CLI remains 2.1.116. Local governance passed for the rendered
candidate; its signed commit and regenerated lifecycle shards are checked
again before submission. Actual hosted checks, AI review, scoped owner
Environment approval and any required merge group must pass before landing.

## 7. Revision 21 and spec-spine 0.31.0 refresh (2026-10-28)

The owner directed the Statecraft profile revision 21 and spec-spine 0.31.0
fleet rollout. Statecraft CLI main at
`167a02f3ce69472c029bdd64d0bcd04421e3df75` registers `github-actions-rust`
revision 21 and links spec-spine-core 0.31.0. Its plan withholds the whole
profile while this repository pins `=0.28.0`, because that pin does not admit
the linked producer, so the pin move and the profile upgrade are one change.
This section records that consent; sections 3 to 6 remain the historical
record of the revision 14 migration.

- The exact pin moves to `required_version = "=0.31.0"` in `spec-spine.toml`,
  installed at `.bin/spec-spine`. This supersedes the `=0.28.0` pin in
  section 3, section 4 and R-1; the environment's engine and producer
  versions agree at 0.31.0.
- Profile revision 21 replaces revision 14. Revisions 15 to 21 arrive
  together: the rendered remote desired-state document, governance documents
  read by the AI review as base blobs, a required preflight job with
  job-level concurrency, failure summaries with the cache artifact drop, the
  AI review stall watchdog, and the AI review verdict published as a
  `statecraft-ai-review` check run.
- The rendered profile is revision 21 with renderer identity
  `29183723d833fc7b8c332dbac0e83edfb15eafe2ffc50f01c817f89a70785217`. The
  reviewed setup plan identity is
  `2efe8b8ee5421a3dbe6adf85f3f1fa5212e4c1a671d0d97c641460025631d0bb`.
  Managed files are produced through plan and apply, never hand-edited.
- The recorded setup parameters, the ordinary Rust code gate and the required
  all-features job are retained. That job, the preflight job, ordinary code
  and governance must pass through the required `ci-gate`. The reviewer CLI
  remains 2.1.116.
- The `AGENTS.md` "Continuous integration" section states revision 21; this
  spec refines that statement.

## 8. Revision 29 prerequisites: spec-spine 0.32.0 and deny.toml (2026-11-26)

The owner directed on 2026-11-26 that every Statecraft-governed repository
adopt `github-actions-rust` revision 29. Statecraft CLI main at
`68832a2a97b9b53151a1f2e365a13ef65a5a6d39` registers revision 29 and links
spec-spine-core 0.32.0. Its plan withholds the whole profile for two unmet
prerequisites: the pin `=0.31.0` does not admit the linked producer, and
revision 22 requires a committed `deny.toml`, which Statecraft never writes.
Revision 22 also renders a policy-isolation guard that refuses a change to
`spec-spine.toml`, `deny.toml` or any Cargo manifest beside other paths, so
this policy step lands first and alone, and the render follows.

- The exact pin moves to `required_version = "=0.32.0"`, installed at
  `.bin/spec-spine`. This supersedes section 7's `=0.31.0`.
- `deny.toml` denies yanked crates, unknown registries and git sources, and
  wildcard registry requirements (a path dependency is exempt, `allow-wildcard-paths`), and allows the licenses the dependency graph uses
  (Apache-2.0, MIT, Unicode-3.0). The lockfile passes it with no advisory,
  ban, license or source error. It joins the index's hashed inputs.
- No managed file changes; the managed installer already reads the pin.

## 9. Profile revision 49 (2026-12-25)

This entry adopts `github-actions-rust` revision 49, from revision 21, rendered
by the released statecraft-cli 0.3.0 with `env upgrade` and not by hand
(renderer identity `041f78eff1cd5794d5bdc76c38729de217c49cee2599f75d19d9070392a6c7bb`,
plan `setup-upgrade:9e7214c70bfbea328db6780374558c4ebb77e5ae6532de7198a51670a27b07a1`).
Under it the judging jobs take their tools and the tools' configuration from
the base commit or from a verified release, install the pinned spec-spine from
its attested release without a cache, and give their verdicts before anything
of the change runs. A waiver that covers more than dependency manifests and
lock files asks for the owner. `governance.owner_signers` is recorded, which
every revision since 37 requires: a reserved act is then the owner's signature
over the pull request's head, beside the environment approval.
`AGENTS.md` names the revision. The exact pin in `spec-spine.toml` stays `=0.32.0`, and the
environment record, which still named 0.31.0, now agrees with it. Four required
jobs are new here, all from revision 22: `supply-chain`, `workflow-lint`,
`sg-scan` and `secret-scan`. The policy also records the later revisions'
parameters at their defaults (`freeDisk` false, `runner` `ubuntu-latest`,
`supplyChain` `cargo`). Apart from `governance.owner_signers`, no parameter this
repository declared changes, every job it required stays required, and no product
behavior changes.

The profile's `workflow-lint` job, new here, reads every workflow, so the ones
this repository wrote (`release.yml`) change with it: each action is pinned to the
commit its tag names today, the checkout leaves no credentials behind, and the
token starts read-only. What a release publishes, and how, is unchanged.

## 10. spec-spine 0.33.0 ahead of profile revision 51 (2026-12-26)

The released statecraft-cli 0.4.0 registers `github-actions-rust` revision 51
and links spec-spine-core 0.33.0. Its `env upgrade` withholds the whole profile
while the exact pin differs from that, and the policy-isolation guard refuses
`spec-spine.toml` beside other paths. So the pin moves to `=0.33.0` first and
alone, with this entry and the regenerated records, and the profile upgrade
follows. No managed file changes, and `check` and `lint` pass
under 0.33.0 with no corpus edit.

One rule widens (spec-spine spec 214): a diff made only of version moves in
`rust-toolchain.toml`, `spec-spine.toml` or existing cargo-vet exemptions counts
as dependency-only where `auto_waive_dependency_only` is true, as it is here. On
a copy of this change holding only the pin and the index, `couple` under 0.33.0
exits 0 and reports the violation as auto-waived.

## 11. Profile revision 51 (2026-12-26)

This entry adopts `github-actions-rust` revision 51, from revision 49, rendered
by the released statecraft-cli 0.4.0 with `env upgrade` and not by hand
(renderer identity `832b33119b0193d584c5188042b8fa203e8303e9aee2353ce95b60fe66b5b723`,
plan `setup-upgrade:ae394d2e29ec3b8c23cc7b9493e7ba331f08174841ad1571c9156d275f434afb`),
over the 0.33.0 pin of section 10. Revision 50 also admits an owner's signature
over the content of a change (statecraft-cli spec 169), so a rebase that keeps
the change keeps the signature; a signature over one head stays valid.
Revision 51 adds `review.bump_labels` (statecraft-cli spec 196), which this
repository does not declare. No recorded parameter changes, every required job
stays required, none is added, and no product behavior changes. `AGENTS.md`
names the revision.
