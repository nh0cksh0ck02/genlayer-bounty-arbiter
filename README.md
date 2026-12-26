# BountyArbiter — GitHub PR Bounty Arbitration Primitive

A standalone GenLayer Intelligent Contract that arbitrates open-source GitHub Pull Request bounties using canonical git patch verification, SHA-pinned anti-bait-and-switch checks, deterministic structural gates, integer `u256` payout math, and Equivalence Principle semantic review.

- **GenLayer Studio Contract:** `0x594aB2e7afe70C8B4b9E3709da6B19abd6EC4204`
- **Studio Explorer:** https://explorer-studio.genlayer.com/address/0x594aB2e7afe70C8B4b9E3709da6B19abd6EC4204
- **Network:** GenLayer Studionet (`https://studio.genlayer.com/api`)

## Architecture & Security Guarantees

1. **Canonical Patch Fetching:** Fetches raw git patches directly from `https://patch-diff.githubusercontent.com/raw/{owner}/{repo}/pull/{pr_number}.patch` (strict `owner/repo` validation, no arbitrary URL injection).
2. **Hunk-Scoped Git Patch Parser & SHA Pinning:**
   - Parses `From <40-hex>` headers (taking the latest commit SHA for multi-commit PRs), `diff --git` changed paths, and `+` / `-` counts strictly inside `@@` hunk bodies (ignoring commit headers and `+++`/`---` lines).
   - Computes canonical `patch_sha256` and rejects any PR whose live `observed_head_sha` differs from the caller's `expected_head_sha` (`SHA_MISMATCH`), preventing post-submission bait-and-switch edits.
3. **Deterministic Structural Hard Gates (Zero LLM Cost):**
   - Verifies changed files match `required_path_prefix`, `files_changed <= max_changed_files`, and `additions >= min_additions` before invoking validator LLMs.
4. **AI Semantic Spec Review (Equivalence Principle):**
   - Evaluates the bounded patch diff against the bounty's `spec_criteria`, returning structured JSON (`verdict`, `score`, `rationale`) with validator cross-checking.
5. **Deterministic Integer Payout Math:**
   - `APPROVED` (`10000` bps / 100%), `PARTIAL` (`5000` bps / 50%), `REJECTED` / `STRUCTURAL_FAIL` / `SHA_MISMATCH` (`0` bps).
   - Computed strictly with integer `u256` division (`(reward_units * payout_bps) // 10000`) — zero floating point.
6. **Permissionless Disputes (`dispute_verdict`):** Anyone can challenge an evaluation to trigger live re-arbitration; overturns update `verdict`, `payout_bps`, `payout_units`, and award reputation.

## Contract Methods (`11` total: `6` view, `5` write)

| Type | Method | Description |
|------|--------|-------------|
| write | `create_bounty` | Register a PR bounty spec (`repo`, `spec_criteria`, `required_path_prefix`, `min_additions`, `max_changed_files`, `reward_units`). |
| write | `set_bounty_active` | Owner-only toggle to pause or resume a bounty. |
| write | `update_bounty_spec` | Owner-only update of `spec_criteria` and `reward_units`. |
| write | `evaluate_submission` | Fetch live PR patch, verify SHA + structural gates + AI spec review, and store payout verdict. |
| write | `dispute_verdict` | Permissionless re-evaluation of a finalized submission. |
| view | `get_bounty`, `list_bounties` | Retrieve bounty definitions. |
| view | `get_submission`, `list_submissions` | Retrieve submission verdicts, patch metrics, SHA-256 hashes, and payouts. |
| view | `preview_payout` | Pure integer payout preview (`u256` math). |
| view | `get_summary_stats` | Global counters (`total_bounties`, `active_bounties`, `total_evaluations`, `total_overturns`). |

## Live Studionet Deployment Evidence

Deployed from `0xf86368EE5C46bbad16aB8371528292f5982e65aA` (full JSON in [`deployment.json`](./deployment.json)):

| Action | Finalized Transaction Hash | Result |
|--------|----------------------------|--------|
| Deploy `BountyArbiter` | `0x17ac728af63475958e3fad1b5974fe630f5a571b3f3efd58d69fcaed24fbc21b` | `SUCCESS` (`status=7`, `result=1`) |
| `create_bounty("ve-lean-proof", ...)` | `0x394c43810f5e04a56aaf03f3d9f3410298513908a0874a4eb1ff83fd3f94d383` | `SUCCESS` (`MuncleUscles/verified-ethereum`, `research/`, `min_additions=20`, `max_changed_files=5`) |
| `evaluate_submission("ve-lean-proof", 184, "6c8867...")` | `0x13490bdfbe005428de9dbe4bd19b72b210a3aa123be507697b510802c933e57b` | `REJECTED`, score `10`, `files_changed=2`, `additions=48`, `observed_head_sha` matched, caught missing Lean proof & theorems |

Sample live rationale:
> *"JSON files added (not Lean sources); partial defs + helper thms only, no Contribution.result, no dyadic closure, no SIMD conformance thm, incomplete patch."*

## Verification & Local Development

```bash
pip install -r requirements.txt

# Static lint & contract validation
genvm-lint check contracts/bounty_arbiter.py

# Direct mode unit tests (10/10 passing)
python -m pytest tests/direct/ -v
```

## License

MIT
