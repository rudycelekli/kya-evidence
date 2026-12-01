# KYA Passport premortem and execution plan

Date: 2026-11-30. Scope: reference implementation, Passport, registry witnesses and hosted OIDC/MCP pilot. This is a code-grounded engineering assessment, not independent certification or standards-body acceptance. The [readiness ledger](WORLD-CLASS-STATUS.md) retains external evidence gates.

## Imagine the pilot failed

The likely failure is an operator trusting a successful local test as proof that an agent, identity, tool effect or independently operated registry is trustworthy. The protocol must preserve exact authority and explicit uncertainty under faults. Broad adoption requires usable integration profiles and evidence from other teams, rather than a claim to cover every use case.

| Failure scenario | Current evidence and impact | Prevention and acceptance criterion | Owner / order |
| --- | --- | --- | --- |
| A broken tool exhausts gateway resources | The HTTP SDK accepted a 2 MiB text response; no transport body budget preceded parsing. | Stream-enforce 1 MiB and a 30-second full-response deadline for JSON, SSE and errors. Prove cancellation, exact accepted bytes and zero automatic resend. ADR-0071 implements this boundary locally. | Maintainer, P0 now |
| A process dies after acceptance but before dispatch | The journal commits accepted before the dispatch claim. ADR-0073 now adds explicit cancellation recovery for this boundary. | An explicit atomic cancelled-before-dispatch terminal outcome is implemented locally. Reopened-database tests and six cross-process races require exactly one winner. It never fabricates a downstream receipt. | Maintainer, P0 candidate |
| A denial cannot be reconstructed | Acceptance has durable audit; rejected proof and Passport paths have no refusal journal. | Add stable refusal codes, input commitments and correlation, bounded retention and rate limits. Prove no credential/token retention and no authorization side effect. | Maintainer, P0 before hosted service |
| A remote registry hides a new revocation | A gateway checks signed history and its local head pin; witnessed fresh global checkpoints are a separate API. | Define authoritative-local versus witnessed-remote profiles. Remote authorization must validate freshness, first-use anchors and persisted checkpoint pins. Test withheld revocation, restart, outage and split views. | Maintainer plus witness operators, P0 |
| A receipt is treated as proof of a real effect | Signatures establish possession and binding; the receipt service can lie about execution. | Qualify the actual downstream receipt source, compare its operation journal with invocation counts, and document assurance limits. | Pilot downstream operator, P0 external |
| A restore rolls replay protection back | SQLite durability covers a host, not every backup or active-active deployment. | Drill backup/restore, stale replicas and concurrent processes; record RTO/RPO and replay refusal. Keep single-writer scope until distributed admission is specified and tested. | Pilot operator, P1 |
| Registration exposes private linkage or attracts abuse | Stable identifiers and historical fingerprints are useful but correlatable. | Define public/private fields, opt-in publication, quotas, retention, deletion semantics and key custody. Run leak and abuse tests plus independent privacy review. | Maintainer plus operator/reviewer, P1 |
| A partner cannot implement the protocol | Public vectors and same-team implementations exist; outside implementations are unverified. | Two independent teams pass frozen vectors and report disagreements. Supply one-command onboarding and narrow MCP/OIDC profiles with unsupported cases explicit. | Independent implementers, P1 external |
| A universal badge overstates assurance | No named outside security reviews, independent operator attestations or real relying-party pilots establish broad readiness. | Publish scoped evidence and uncertainty; complete review/retest and three relying-party pilots before broad claims. Governance and control mappings need their own reviewers. | Maintainer plus independent reviewers, P1 external |

## Delivery sequence

1. Integrate reviewed PRs in dependency order with exact-head CI checks. Repair older overlapping work without dropping adversarial tests. Run the integrated repository and mutation gates.
2. Ship transport resource limits through a tested PR. Validate cancellation recovery, then implement denial auditing and remote registry freshness enforcement as separate reviewable changes.
3. Run a controlled external tenant pilot: normal enrollment/call, principal and agent key rotation, revocation, replay, altered arguments, registry outage and interrupted delivery reconciliation. Preserve redacted configuration commitments and exact revisions.
4. Measure baseline and candidate on the same approved workloads: latency percentiles, throughput, peak memory, audit completeness, error rate, restore time and human intervention. Set acceptance thresholds before collecting results; this plan does not invent performance numbers.
5. Obtain external protocol/implementation security review and privacy review, fix findings and retest. Recruit two independent implementers and two independently administered witnesses, then three relying parties. Outreach and deployment need their own authorized scope.

## Inputs still required for the live pilot

Provide the existing test tenant issuer, client ID, exact registered callback, expected test subject, client authentication mode and approved secret references. Supply an HTTPS gateway deployment and durable storage owner, an approved external MCP endpoint/tool/schema with one scoped test request and expected result, and a receipt endpoint with its signer key and permission for one controlled interruption. Keep secrets in the deployment credential store. Configuration shape and loopback tests are already available in [the hosted pilot guide](HOSTED-PILOT.md).

## Completion rule

Each increment records its input revision, owner, configuration commitments, tests, failures and unresolved assumptions. Local passes, hosted CI, deployment, live operator receipts, independent review and adoption remain distinct. No numeric 10/10 rating is justified while required external evidence is absent. This plan is the current execution queue; it does not register background jobs.
