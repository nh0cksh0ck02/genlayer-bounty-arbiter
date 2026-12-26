# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }
"""
BountyArbiter — GitHub Pull Request Spec Adjudicator & Bounty Payout Scorer on GenLayer.

Fetches unified git patches from GitHub's CDN (`patch-diff.githubusercontent.com`)
to avoid unauthenticated REST API throttling on validator nodes, then runs a
two-phase hybrid consensus pipeline:
1. Deterministic patch parser extracts the PR head commit SHA, unique touched
   files, hunk-scoped addition/deletion counts, SHA-256 patch digest, and
   hard structural gates (SHA pinning, required path prefix, min additions,
   max changed files).
2. Independent AI specification review grades patch adherence (`APPROVED`,
   `PARTIAL`, `CHANGES_REQUESTED`, `REJECTED`) with pure integer basis-point
   payout computation (`u256`) and permissionless dispute re-adjudication.
"""

from dataclasses import dataclass
import hashlib
import json
from genlayer import *

ERROR_EXPECTED = "[EXPECTED]"
ERROR_EXTERNAL = "[EXTERNAL]"
ERROR_TRANSIENT = "[TRANSIENT]"
ERROR_LLM = "[LLM_ERROR]"

AI_VERDICTS = ("APPROVED", "PARTIAL", "CHANGES_REQUESTED", "REJECTED")
HEX_CHARS = "0123456789abcdef"


@allow_storage
@dataclass
class BountySpec:
    bounty_id: str
    repo: str
    spec_criteria: str
    required_path_prefix: str
    min_additions: u256
    max_changed_files: u256
    reward_units: u256
    active: bool
    owner: str


@allow_storage
@dataclass
class SubmissionVerdict:
    submission_id: str
    bounty_id: str
    repo: str
    pr_number: u256
    expected_head_sha: str
    observed_head_sha: str
    files_changed: u256
    additions: u256
    deletions: u256
    patch_sha256: str
    verdict: str
    score: u256
    payout_bps: u256
    payout_units: u256
    rationale: str
    dispute_status: str
    submitter: str
    challenger: str


def _validate_nonempty(value: str, label: str, max_len: int) -> str:
    cleaned = value.strip()
    if len(cleaned) == 0 or len(cleaned) > max_len:
        raise gl.vm.UserError(
            f"{ERROR_EXPECTED} Invalid {label}: length must be 1..{max_len}"
        )
    return cleaned


def _validate_id(value: str, label: str) -> str:
    cleaned = _validate_nonempty(value, label, 64)
    for ch in cleaned:
        if ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_":
            raise gl.vm.UserError(
                f"{ERROR_EXPECTED} Invalid {label}: allowed characters are A-Z, a-z, 0-9, '-', '_'"
            )
    return cleaned


def _validate_repo(repo: str) -> str:
    cleaned = _validate_nonempty(repo, "repo", 140)
    parts = cleaned.split("/")
    if len(parts) != 2 or len(parts[0]) == 0 or len(parts[1]) == 0:
        raise gl.vm.UserError(
            f"{ERROR_EXPECTED} Invalid repo format: expected 'owner/name'"
        )
    allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
    for seg in parts:
        if seg in (".", ".."):
            raise gl.vm.UserError(f"{ERROR_EXPECTED} Invalid repo segment: {seg}")
        for ch in seg:
            if ch not in allowed:
                raise gl.vm.UserError(
                    f"{ERROR_EXPECTED} Invalid character in repo slug: {ch}"
                )
    return cleaned


def _validate_sha(sha: str) -> str:
    cleaned = sha.strip().lower()
    if cleaned == "":
        return ""
    if len(cleaned) != 40 or not all(c in HEX_CHARS for c in cleaned):
        raise gl.vm.UserError(
            f"{ERROR_EXPECTED} expected_head_sha must be empty or 40 lowercase hex chars"
        )
    return cleaned


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _parse_git_patch(patch_text: str) -> dict:
    """Deterministically parse commit SHA, files, and hunk line counts from a .patch."""
    observed_head_sha = ""
    touched_files: list[str] = []
    seen_files: dict[str, bool] = {}
    additions = 0
    deletions = 0
    in_diff = False
    in_hunk = False

    for line in patch_text.splitlines():
        if line.startswith("From "):
            tokens = line.split(" ")
            if len(tokens) >= 2:
                candidate = tokens[1].strip().lower()
                if len(candidate) == 40 and all(c in HEX_CHARS for c in candidate):
                    observed_head_sha = candidate
                    in_diff = False
                    in_hunk = False
            continue

        if line.startswith("diff --git a/") and " b/" in line:
            in_diff = True
            in_hunk = False
            b_idx = line.rfind(" b/")
            path_b = line[b_idx + 3 :].strip()
            if len(path_b) > 0 and path_b not in seen_files:
                seen_files[path_b] = True
                touched_files.append(path_b)
            continue

        if in_diff and line.startswith("@@ "):
            in_hunk = True
            continue

        if in_hunk:
            if line.startswith("+++ ") or line.startswith("--- "):
                continue
            if line.startswith("+"):
                additions += 1
            elif line.startswith("-"):
                deletions += 1

    return {
        "observed_head_sha": observed_head_sha,
        "files": touched_files,
        "files_changed": len(touched_files),
        "additions": additions,
        "deletions": deletions,
        "patch_sha256": _sha256_hex(patch_text),
    }


def _compute_payout_bps(verdict: str, score: int) -> int:
    if verdict == "APPROVED":
        return 10000
    if verdict == "PARTIAL" and score >= 50:
        return 5000
    return 0


def _strip_json_fences(raw_text: str) -> str:
    text = raw_text.strip()
    if text.startswith("```"):
        first_nl = text.find("\n")
        if first_nl != -1:
            text = text[first_nl + 1 :]
        if text.endswith("```"):
            text = text[:-3]
    return text.strip()


def _parse_ai_review(raw) -> dict:
    data = raw
    if isinstance(raw, str):
        cleaned = _strip_json_fences(raw)
        try:
            data = json.loads(cleaned)
        except Exception:
            raise gl.vm.UserError(f"{ERROR_LLM} Model output was not valid JSON")
    if not isinstance(data, dict):
        raise gl.vm.UserError(f"{ERROR_LLM} Model output must be a JSON object")

    verdict = str(data.get("verdict", "")).strip().upper()
    if verdict not in AI_VERDICTS:
        raise gl.vm.UserError(
            f"{ERROR_LLM} Invalid verdict returned by model: {verdict}"
        )

    raw_score = data.get("score", -1)
    if isinstance(raw_score, bool):
        raise gl.vm.UserError(f"{ERROR_LLM} score cannot be boolean")
    if isinstance(raw_score, int):
        score = raw_score
    elif isinstance(raw_score, str) and raw_score.strip().isdigit():
        score = int(raw_score.strip())
    else:
        raise gl.vm.UserError(f"{ERROR_LLM} score must be an integer in 0..100")
    if score < 0 or score > 100:
        raise gl.vm.UserError(f"{ERROR_LLM} score out of bounds: {score}")

    rationale = str(data.get("rationale", "")).strip()[:320]
    if len(rationale) == 0:
        raise gl.vm.UserError(f"{ERROR_LLM} rationale must be non-empty")

    return {"verdict": verdict, "score": score, "rationale": rationale}


def _handle_leader_error(leaders_res: gl.vm.Result, leader_fn) -> bool:
    leader_msg = leaders_res.message if hasattr(leaders_res, "message") else ""
    try:
        leader_fn()
        return False
    except gl.vm.UserError as e:
        validator_msg = e.message if hasattr(e, "message") else str(e)
        if validator_msg.startswith(ERROR_EXPECTED) or validator_msg.startswith(
            ERROR_EXTERNAL
        ):
            return validator_msg == leader_msg
        if validator_msg.startswith(ERROR_TRANSIENT) and leader_msg.startswith(
            ERROR_TRANSIENT
        ):
            return True
        return False
    except Exception:
        return False


def _run_pr_arbitration(
    repo: str,
    pr_number: int,
    spec_criteria: str,
    required_path_prefix: str,
    min_additions: int,
    max_changed_files: int,
    expected_head_sha: str,
    dispute_note: str,
) -> dict:
    patch_url = f"https://patch-diff.githubusercontent.com/raw/{repo}/pull/{pr_number}.patch"

    def leader_fn() -> dict:
        res = gl.nondet.web.get(patch_url)
        status_code = int(res.status)
        if status_code >= 400 and status_code < 500:
            raise gl.vm.UserError(
                f"{ERROR_EXTERNAL} GitHub patch endpoint returned HTTP {status_code}"
            )
        if status_code >= 500:
            raise gl.vm.UserError(
                f"{ERROR_TRANSIENT} GitHub patch endpoint returned HTTP {status_code}"
            )
        if status_code < 200 or status_code >= 300:
            raise gl.vm.UserError(
                f"{ERROR_EXTERNAL} Unexpected HTTP status {status_code}"
            )

        patch_text = res.body.decode("utf-8", errors="replace")
        parsed = _parse_git_patch(patch_text)
        observed_sha = str(parsed["observed_head_sha"])
        files_changed = int(parsed["files_changed"])
        additions = int(parsed["additions"])
        deletions = int(parsed["deletions"])
        patch_sha256 = str(parsed["patch_sha256"])
        files = parsed["files"]

        base = {
            "observed_head_sha": observed_sha,
            "files_changed": files_changed,
            "additions": additions,
            "deletions": deletions,
            "patch_sha256": patch_sha256,
        }

        # Deterministic Gate 1: Pin head commit SHA when provided
        if expected_head_sha != "" and observed_sha != expected_head_sha:
            base["verdict"] = "SHA_MISMATCH"
            base["score"] = 0
            base["rationale"] = (
                f"Expected head SHA {expected_head_sha[:12]} but patch head is "
                f"{observed_sha[:12] if observed_sha else 'missing'}."
            )
            return base

        # Deterministic Gate 2: Structural diff bounds & required path prefix
        if files_changed == 0 or files_changed > max_changed_files:
            base["verdict"] = "STRUCTURAL_FAIL"
            base["score"] = 15
            base["rationale"] = (
                f"files_changed={files_changed} outside allowed range 1..{max_changed_files}."
            )
            return base
        if additions < min_additions:
            base["verdict"] = "STRUCTURAL_FAIL"
            base["score"] = 15
            base["rationale"] = (
                f"additions={additions} is below min_additions={min_additions}."
            )
            return base
        if required_path_prefix != "":
            if not any(f.startswith(required_path_prefix) for f in files):
                base["verdict"] = "STRUCTURAL_FAIL"
                base["score"] = 15
                base["rationale"] = (
                    f"No touched file matches required prefix '{required_path_prefix}'."
                )
                return base

        # Phase 2: Substantive AI Spec Compliance Review
        dispute_block = ""
        if len(dispute_note) > 0:
            dispute_block = f"\nDISPUTE NOTE (re-evaluate carefully): {dispute_note}\n"
        file_list = ", ".join(files[:20])
        excerpt = patch_text[:6000]
        prompt = (
            "You are an impartial software bounty arbiter. Judge whether the GitHub pull "
            "request patch below satisfies the bounty specification.\n"
            f"REPOSITORY: {repo} (PR #{pr_number})\n"
            f"SPEC CRITERIA: {spec_criteria}\n"
            f"FILES CHANGED ({files_changed}): {file_list}\n"
            f"DIFF STATS: +{additions} / -{deletions} lines\n"
            f"{dispute_block}"
            "UNIFIED PATCH EXCERPT:\n"
            f"{excerpt}\n\n"
            "Return ONLY a JSON object with exact keys:\n"
            '- "verdict": one of "APPROVED", "PARTIAL", "CHANGES_REQUESTED", "REJECTED"\n'
            '- "score": integer from 0 to 100\n'
            '- "rationale": concise factual review grounded in the patch (<= 280 chars)'
        )
        ai_raw = gl.nondet.exec_prompt(prompt, response_format="json")
        review = _parse_ai_review(ai_raw)
        base["verdict"] = review["verdict"]
        base["score"] = review["score"]
        base["rationale"] = review["rationale"]
        return base

    def validator_fn(leaders_res: gl.vm.Result) -> bool:
        if not isinstance(leaders_res, gl.vm.Return):
            return _handle_leader_error(leaders_res, leader_fn)
        ld = leaders_res.calldata
        if not isinstance(ld, dict):
            return False
        val = leader_fn()
        if str(ld.get("patch_sha256", "")) != str(val.get("patch_sha256", "")):
            return False
        if str(ld.get("observed_head_sha", "")) != str(val.get("observed_head_sha", "")):
            return False
        if str(ld.get("verdict", "")) != str(val.get("verdict", "")):
            return False
        leader_score = int(ld.get("score", -999))
        val_score = int(val.get("score", -999))
        if abs(leader_score - val_score) > 15:
            return False
        return True

    return gl.vm.run_nondet_unsafe(leader_fn, validator_fn)


class BountyArbiter(gl.Contract):
    bounties: TreeMap[str, BountySpec]
    submissions: TreeMap[str, SubmissionVerdict]
    bounty_ids: DynArray[str]
    submission_ids: DynArray[str]
    total_evaluations: u256
    total_overturns: u256

    def __init__(self):
        self.total_evaluations = u256(0)
        self.total_overturns = u256(0)

    def _bounty_to_dict(self, b: BountySpec) -> dict:
        return {
            "bounty_id": b.bounty_id,
            "repo": b.repo,
            "spec_criteria": b.spec_criteria,
            "required_path_prefix": b.required_path_prefix,
            "min_additions": int(b.min_additions),
            "max_changed_files": int(b.max_changed_files),
            "reward_units": int(b.reward_units),
            "active": bool(b.active),
            "owner": b.owner,
        }

    def _sub_to_dict(self, s: SubmissionVerdict) -> dict:
        return {
            "submission_id": s.submission_id,
            "bounty_id": s.bounty_id,
            "repo": s.repo,
            "pr_number": int(s.pr_number),
            "expected_head_sha": s.expected_head_sha,
            "observed_head_sha": s.observed_head_sha,
            "files_changed": int(s.files_changed),
            "additions": int(s.additions),
            "deletions": int(s.deletions),
            "patch_sha256": s.patch_sha256,
            "verdict": s.verdict,
            "score": int(s.score),
            "payout_bps": int(s.payout_bps),
            "payout_units": int(s.payout_units),
            "rationale": s.rationale,
            "dispute_status": s.dispute_status,
            "submitter": s.submitter,
            "challenger": s.challenger,
        }

    def _require_owner(self, bounty: BountySpec) -> None:
        caller = gl.message.sender_address.as_hex
        if caller.lower() != bounty.owner.lower():
            raise gl.vm.UserError(
                f"{ERROR_EXPECTED} Only bounty owner may perform this action"
            )

    @gl.public.write
    def create_bounty(
        self,
        bounty_id: str,
        repo: str,
        spec_criteria: str,
        required_path_prefix: str,
        min_additions: int,
        max_changed_files: int,
        reward_units: int,
    ) -> None:
        bid = _validate_id(bounty_id, "bounty_id")
        if bid in self.bounties:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} Bounty already exists: {bid}")
        repo_slug = _validate_repo(repo)
        criteria = _validate_nonempty(spec_criteria, "spec_criteria", 1200)
        prefix = required_path_prefix.strip()
        if len(prefix) > 120 or ".." in prefix or prefix.startswith("/"):
            raise gl.vm.UserError(f"{ERROR_EXPECTED} Invalid required_path_prefix")
        min_add = int(min_additions)
        max_files = int(max_changed_files)
        reward = int(reward_units)
        if min_add < 0 or min_add > 100000:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} min_additions out of bounds")
        if max_files < 1 or max_files > 200:
            raise gl.vm.UserError(
                f"{ERROR_EXPECTED} max_changed_files must be between 1 and 200"
            )
        if reward < 1:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} reward_units must be >= 1")

        owner = gl.message.sender_address.as_hex
        self.bounties[bid] = BountySpec(
            bounty_id=bid,
            repo=repo_slug,
            spec_criteria=criteria,
            required_path_prefix=prefix,
            min_additions=u256(min_add),
            max_changed_files=u256(max_files),
            reward_units=u256(reward),
            active=True,
            owner=owner,
        )
        self.bounty_ids.append(bid)

    @gl.public.write
    def set_bounty_active(self, bounty_id: str, active: bool) -> None:
        bid = _validate_id(bounty_id, "bounty_id")
        if bid not in self.bounties:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} Unknown bounty: {bid}")
        b = self.bounties[bid]
        self._require_owner(b)
        b.active = bool(active)
        self.bounties[bid] = b

    @gl.public.write
    def update_bounty_reward(self, bounty_id: str, new_reward_units: int) -> None:
        bid = _validate_id(bounty_id, "bounty_id")
        if bid not in self.bounties:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} Unknown bounty: {bid}")
        b = self.bounties[bid]
        self._require_owner(b)
        reward = int(new_reward_units)
        if reward < 1:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} new_reward_units must be >= 1")
        b.reward_units = u256(reward)
        self.bounties[bid] = b

    @gl.public.write
    def evaluate_submission(
        self,
        bounty_id: str,
        pr_number: int,
        expected_head_sha: str,
    ) -> str:
        bid = _validate_id(bounty_id, "bounty_id")
        if bid not in self.bounties:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} Unknown bounty: {bid}")
        b = self.bounties[bid]
        if not b.active:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} Bounty is inactive: {bid}")
        pr_num = int(pr_number)
        if pr_num < 1:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} pr_number must be >= 1")
        exp_sha = _validate_sha(expected_head_sha)

        # Copy storage fields to locals before nondet execution
        repo_slug = str(b.repo)
        criteria = str(b.spec_criteria)
        prefix = str(b.required_path_prefix)
        min_add = int(b.min_additions)
        max_files = int(b.max_changed_files)
        reward = int(b.reward_units)
        submitter = gl.message.sender_address.as_hex

        result = _run_pr_arbitration(
            repo_slug, pr_num, criteria, prefix, min_add, max_files, exp_sha, ""
        )

        verdict = str(result["verdict"])
        score = int(result["score"])
        payout_bps = _compute_payout_bps(verdict, score)
        payout_units = (reward * payout_bps) // 10000

        next_num = int(self.total_evaluations) + 1
        sub_id = f"{bid}:pr{pr_num}:{next_num}"
        self.total_evaluations = u256(next_num)
        self.submissions[sub_id] = SubmissionVerdict(
            submission_id=sub_id,
            bounty_id=bid,
            repo=repo_slug,
            pr_number=u256(pr_num),
            expected_head_sha=exp_sha,
            observed_head_sha=str(result["observed_head_sha"]),
            files_changed=u256(int(result["files_changed"])),
            additions=u256(int(result["additions"])),
            deletions=u256(int(result["deletions"])),
            patch_sha256=str(result["patch_sha256"]),
            verdict=verdict,
            score=u256(score),
            payout_bps=u256(payout_bps),
            payout_units=u256(payout_units),
            rationale=str(result["rationale"]),
            dispute_status="NONE",
            submitter=submitter,
            challenger="",
        )
        self.submission_ids.append(sub_id)
        return sub_id

    @gl.public.write
    def dispute_verdict(self, submission_id: str, dispute_note: str) -> str:
        sid = _validate_nonempty(submission_id, "submission_id", 120)
        if sid not in self.submissions:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} Unknown submission: {sid}")
        s = self.submissions[sid]
        if s.dispute_status != "NONE":
            raise gl.vm.UserError(
                f"{ERROR_EXPECTED} Submission has already been disputed: {sid}"
            )
        if s.bounty_id not in self.bounties:
            raise gl.vm.UserError(
                f"{ERROR_EXPECTED} Bounty missing for submission: {s.bounty_id}"
            )
        note = _validate_nonempty(dispute_note, "dispute_note", 500)
        b = self.bounties[s.bounty_id]

        repo_slug = str(s.repo)
        pr_num = int(s.pr_number)
        criteria = str(b.spec_criteria)
        prefix = str(b.required_path_prefix)
        min_add = int(b.min_additions)
        max_files = int(b.max_changed_files)
        reward = int(b.reward_units)
        exp_sha = str(s.expected_head_sha)
        prev_verdict = str(s.verdict)
        challenger = gl.message.sender_address.as_hex

        result = _run_pr_arbitration(
            repo_slug, pr_num, criteria, prefix, min_add, max_files, exp_sha, note
        )

        new_verdict = str(result["verdict"])
        new_score = int(result["score"])
        s.challenger = challenger
        if new_verdict != prev_verdict:
            payout_bps = _compute_payout_bps(new_verdict, new_score)
            s.observed_head_sha = str(result["observed_head_sha"])
            s.files_changed = u256(int(result["files_changed"]))
            s.additions = u256(int(result["additions"]))
            s.deletions = u256(int(result["deletions"]))
            s.patch_sha256 = str(result["patch_sha256"])
            s.verdict = new_verdict
            s.score = u256(new_score)
            s.payout_bps = u256(payout_bps)
            s.payout_units = u256((reward * payout_bps) // 10000)
            s.rationale = str(result["rationale"])
            s.dispute_status = "OVERTURNED"
            self.total_overturns = u256(int(self.total_overturns) + 1)
        else:
            s.dispute_status = "UPHELD"

        self.submissions[sid] = s
        return s.dispute_status

    @gl.public.view
    def get_bounty(self, bounty_id: str) -> dict:
        bid = bounty_id.strip()
        if bid not in self.bounties:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} Unknown bounty: {bid}")
        return self._bounty_to_dict(self.bounties[bid])

    @gl.public.view
    def list_bounties(self) -> list[dict]:
        out: list[dict] = []
        for bid in self.bounty_ids:
            if bid in self.bounties:
                out.append(self._bounty_to_dict(self.bounties[bid]))
        return out

    @gl.public.view
    def get_submission(self, submission_id: str) -> dict:
        sid = submission_id.strip()
        if sid not in self.submissions:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} Unknown submission: {sid}")
        return self._sub_to_dict(self.submissions[sid])

    @gl.public.view
    def list_submissions(self) -> list[dict]:
        out: list[dict] = []
        for sid in self.submission_ids:
            if sid in self.submissions:
                out.append(self._sub_to_dict(self.submissions[sid]))
        return out

    @gl.public.view
    def preview_payout(self, reward_units: int, verdict: str, score: int) -> dict:
        reward = int(reward_units)
        sc = int(score)
        v = verdict.strip().upper()
        if reward < 0 or sc < 0 or sc > 100:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} Invalid payout preview inputs")
        bps = _compute_payout_bps(v, sc)
        return {
            "verdict": v,
            "score": sc,
            "payout_bps": bps,
            "payout_units": (reward * bps) // 10000,
        }

    @gl.public.view
    def get_summary_stats(self) -> dict:
        active_bounties = 0
        for bid in self.bounty_ids:
            if bid in self.bounties and self.bounties[bid].active:
                active_bounties += 1
        return {
            "total_bounties": len(self.bounty_ids),
            "active_bounties": active_bounties,
            "total_evaluations": int(self.total_evaluations),
            "total_overturns": int(self.total_overturns),
        }
