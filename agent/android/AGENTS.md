# agent/android/: the device agent

Read the root `AGENTS.md` and `CONTEXT.md` first. The pattern: a `*Policy` object decides and imports nothing from `android.*`; the `*Steward` beside it only makes the platform calls. Platform limits: `docs/android-constraints.md`.

Last checked against the code: 2026-12-27.

## Test

- `bash agent/tools/jvm-lane-check.sh` from the root needs no Android SDK. It covers the sources without an `android.*` import; CI builds and tests the rest.
- A test runs there only when its file is named after its source, `XPolicy.kt` and `XPolicyTest.kt`.

## What a merge does

It builds and signs the agent, and the server image is then built again because it carries the agent. No device gets it before the operator repins the server.

## Traps

- A steward that is written and tested but not in `BootPlan.STEPS` never runs: a lock did nothing while three tests passed. Add the step and its line in `BootPlanTest`.
- A step records its success only after the write was read back. A mark set too early stops every retry until the next reboot (#382).
- Delete the file of a reboot or wipe order after the server took the acknowledgment and before the action. A delete that fails is logged and never stops the action (#379).
- A setting that a later policy no longer names must be taken back. Keep a marker of what the agent set, and test the removal, not only the change (#381).
- A device before its first unlock cannot read ordinary storage. What must run at boot reads device protected storage (#360).
- `agent/tools/jvm-tests.sh` on a machine that never ran Gradle: it stops with `missing jar: org.jetbrains.kotlin:kotlin-compiler-embeddable`; run `bash agent/tools/jvm-lane-check.sh`, which fetches the pinned jars itself.
- `Maven Central 429` in CI is the registry's limit, not your change. Run the failed job again once (#354, #368, #383).
