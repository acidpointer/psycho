# Reporter-only Psycho engine-fix exception

Status: active exception.

Last updated: 2026-10-18.

This exception applies only to `psycho-engine-fixes`. It permits an unreleased
defensive candidate when a supplied real-runtime report proves the faulting
native consumer and invalid input contract, but the user cannot reproduce the
reporter's workload. The user must explicitly authorize the named incident.

The authorization permits an edit and candidate handoff without a fail-first
reproduction. The root rules for user-only runtime testing, evidence,
binary contracts, scope, safety, compatibility, and reporting still apply.

Before editing, prove the shared intervention point, complete native caller
coverage, ABI, every field or callback inspected, and a fail-closed result
callers already tolerate. Keep the invalidating owner, exact race, allocator
attribution, and mod attribution unresolved unless direct evidence proves them.

The candidate must be allocator-mode and mod agnostic. Do not classify
ownership, identify modules, allowlist vtables or code, mutate ownership or
reference counts, hook destructors, or patch another mod. Valid inputs chain the
installed provider unchanged; invalid inputs take only the proven fail-closed
result.

Static qualification requires focused tests, the supported 32-bit release
build, formatting, `git diff --check`, final diff review, and a durable contract
that separates runtime evidence, binary proof, and unresolved facts.

Hand off as a candidate for user validation. Runtime acceptance requires the
user to confirm at least one guard rejection and continued gameplay, using
reporter evidence if needed. Changes to the pre-deferred startup footprint also
require the user to confirm the startup document's Proton load-to-gameplay gate.
