"""Direct mode unit tests for BountyArbiter Intelligent Contract."""

import json

from tests.direct.conftest import to_hex

HEAD_SHA = "6c8867230a59e3bd77149888be840576becf8cd6"
OTHER_SHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

VALID_PATCH = f"""From {HEAD_SHA} Mon Sep 17 00:00:00 2001
From: dev <dev@example.org>
Date: Sun, 6 Dec 2026 10:00:00 +0700
Subject: [PATCH] Add formal proof artifact

+ignore line in commit message
---
 research/artifacts/proof.json | 8 ++++++++
 1 file changed, 8 insertions(+)

diff --git a/research/artifacts/proof.json b/research/artifacts/proof.json
new file mode 100644
index 0000000..1234567
--- /dev/null
+++ b/research/artifacts/proof.json
@@ -0,0 +1,8 @@
+{{
+  "theorem": "Contribution.result",
+  "status": "proved",
+  "line4": "a",
+  "line5": "b",
+  "line6": "c",
+  "line7": "d"
+}}
"""

MULTI_FILE_PATCH = f"""From {HEAD_SHA} Mon Sep 17 00:00:00 2001
Subject: [PATCH] Too many files

diff --git a/docs/a.md b/docs/a.md
@@ -0,0 +1 @@
+a
diff --git a/docs/b.md b/docs/b.md
@@ -0,0 +1 @@
+b
diff --git a/docs/c.md b/docs/c.md
@@ -0,0 +1 @@
+c
"""


def _setup_bounty(c, vm, owner, bid="ve-proof", prefix="research/", min_add=5, max_files=2, reward=1000):
    vm.sender = owner
    c.create_bounty(
        bid,
        "MuncleUscles/verified-ethereum",
        "Deliver a formal proof JSON artifact inside research/ with zero sorry.",
        prefix,
        min_add,
        max_files,
        reward,
    )


def test_create_bounty_and_repo_validation(direct_vm, direct_deploy, direct_alice):
    c = direct_deploy("contracts/bounty_arbiter.py")
    _setup_bounty(c, direct_vm, direct_alice)

    b = c.get_bounty("ve-proof")
    assert b["repo"] == "MuncleUscles/verified-ethereum"
    assert b["reward_units"] == 1000
    assert b["owner"] == to_hex(direct_alice)
    assert len(c.list_bounties()) == 1

    for bad_repo in ("noslash", "a/b/c", "../evil", "owner/repo with space"):
        with direct_vm.expect_revert("[EXPECTED]"):
            c.create_bounty("bad-" + str(len(bad_repo)), bad_repo, "spec", "", 1, 5, 100)


def test_owner_only_bounty_controls(direct_vm, direct_deploy, direct_alice, direct_bob):
    c = direct_deploy("contracts/bounty_arbiter.py")
    _setup_bounty(c, direct_vm, direct_alice)

    direct_vm.sender = direct_bob
    with direct_vm.expect_revert("Only bounty owner"):
        c.set_bounty_active("ve-proof", False)
    with direct_vm.expect_revert("Only bounty owner"):
        c.update_bounty_reward("ve-proof", 2000)

    direct_vm.sender = direct_alice
    c.update_bounty_reward("ve-proof", 1500)
    c.set_bounty_active("ve-proof", False)
    b = c.get_bounty("ve-proof")
    assert b["reward_units"] == 1500
    assert b["active"] is False


def test_sha_mismatch_hard_gate(direct_vm, direct_deploy, direct_alice):
    c = direct_deploy("contracts/bounty_arbiter.py")
    _setup_bounty(c, direct_vm, direct_alice)
    direct_vm.mock_web(
        r".*patch-diff\.githubusercontent\.com/raw/MuncleUscles/verified-ethereum/pull/184\.patch.*",
        {"status": 200, "body": VALID_PATCH},
    )

    sid = c.evaluate_submission("ve-proof", 184, OTHER_SHA)
    s = c.get_submission(sid)
    assert s["verdict"] == "SHA_MISMATCH"
    assert s["observed_head_sha"] == HEAD_SHA
    assert s["additions"] == 8
    assert s["files_changed"] == 1
    assert s["payout_bps"] == 0
    assert s["payout_units"] == 0


def test_structural_fail_path_prefix_and_max_files(direct_vm, direct_deploy, direct_alice):
    c = direct_deploy("contracts/bounty_arbiter.py")
    _setup_bounty(c, direct_vm, direct_alice, prefix="research/", min_add=1, max_files=2)
    direct_vm.mock_web(
        r".*pull/10\.patch.*",
        {"status": 200, "body": MULTI_FILE_PATCH},
    )

    sid = c.evaluate_submission("ve-proof", 10, "")
    s = c.get_submission(sid)
    assert s["verdict"] == "STRUCTURAL_FAIL"
    assert s["files_changed"] == 3
    assert s["payout_units"] == 0

    _setup_bounty(c, direct_vm, direct_alice, bid="ve-prefix", prefix="research/", min_add=1, max_files=5)
    sid2 = c.evaluate_submission("ve-prefix", 10, "")
    assert c.get_submission(sid2)["verdict"] == "STRUCTURAL_FAIL"


def test_structural_fail_min_additions(direct_vm, direct_deploy, direct_alice):
    c = direct_deploy("contracts/bounty_arbiter.py")
    _setup_bounty(c, direct_vm, direct_alice, min_add=50)
    direct_vm.mock_web(r".*pull/184\.patch.*", {"status": 200, "body": VALID_PATCH})

    sid = c.evaluate_submission("ve-proof", 184, HEAD_SHA)
    s = c.get_submission(sid)
    assert s["verdict"] == "STRUCTURAL_FAIL"
    assert s["additions"] == 8


def test_approved_submission_full_payout(direct_vm, direct_deploy, direct_alice, direct_bob):
    c = direct_deploy("contracts/bounty_arbiter.py")
    _setup_bounty(c, direct_vm, direct_alice, reward=1234)
    direct_vm.mock_web(r".*pull/184\.patch.*", {"status": 200, "body": VALID_PATCH})
    direct_vm.mock_llm(
        r".*software bounty arbiter.*",
        json.dumps(
            {
                "verdict": "APPROVED",
                "score": 96,
                "rationale": "Artifact is inside research/ and satisfies all spec criteria.",
            }
        ),
    )

    direct_vm.sender = direct_bob
    sid = c.evaluate_submission("ve-proof", 184, HEAD_SHA)
    s = c.get_submission(sid)
    assert s["verdict"] == "APPROVED"
    assert s["score"] == 96
    assert s["payout_bps"] == 10000
    assert s["payout_units"] == 1234
    assert s["files_changed"] == 1
    assert s["additions"] == 8
    assert len(s["patch_sha256"]) == 64


def test_partial_and_rejected_payout_tiers(direct_vm, direct_deploy, direct_alice):
    c = direct_deploy("contracts/bounty_arbiter.py")
    _setup_bounty(c, direct_vm, direct_alice, reward=999)
    direct_vm.mock_web(r".*pull/184\.patch.*", {"status": 200, "body": VALID_PATCH})
    direct_vm.mock_llm(
        r".*software bounty arbiter.*",
        json.dumps({"verdict": "PARTIAL", "score": 65, "rationale": "Covers main lemma only."}),
    )

    sid1 = c.evaluate_submission("ve-proof", 184, HEAD_SHA)
    s1 = c.get_submission(sid1)
    assert s1["payout_bps"] == 5000
    assert s1["payout_units"] == 499  # integer floor division

    direct_vm.clear_mocks()
    direct_vm.mock_web(r".*pull/184\.patch.*", {"status": 200, "body": VALID_PATCH})
    direct_vm.mock_llm(
        r".*software bounty arbiter.*",
        json.dumps({"verdict": "REJECTED", "score": 20, "rationale": "Does not prove theorem."}),
    )
    sid2 = c.evaluate_submission("ve-proof", 184, HEAD_SHA)
    assert c.get_submission(sid2)["payout_units"] == 0


def test_preview_payout_integer_math(direct_deploy):
    c = direct_deploy("contracts/bounty_arbiter.py")
    assert c.preview_payout(1001, "APPROVED", 90)["payout_units"] == 1001
    assert c.preview_payout(1001, "PARTIAL", 50)["payout_units"] == 500
    assert c.preview_payout(1001, "PARTIAL", 49)["payout_units"] == 0
    assert c.preview_payout(1001, "CHANGES_REQUESTED", 80)["payout_units"] == 0


def test_external_404_and_transient_503(direct_vm, direct_deploy, direct_alice):
    c = direct_deploy("contracts/bounty_arbiter.py")
    _setup_bounty(c, direct_vm, direct_alice)
    direct_vm.mock_web(r".*pull/404\.patch.*", {"status": 404, "body": "Not Found"})
    with direct_vm.expect_revert("[EXTERNAL]"):
        c.evaluate_submission("ve-proof", 404, "")

    direct_vm.mock_web(r".*pull/503\.patch.*", {"status": 503, "body": "Unavailable"})
    with direct_vm.expect_revert("[TRANSIENT]"):
        c.evaluate_submission("ve-proof", 503, "")


def test_dispute_upheld_and_overturned(direct_vm, direct_deploy, direct_alice, direct_bob, direct_charlie):
    c = direct_deploy("contracts/bounty_arbiter.py")
    _setup_bounty(c, direct_vm, direct_alice, reward=1000)
    direct_vm.mock_web(r".*pull/184\.patch.*", {"status": 200, "body": VALID_PATCH})
    direct_vm.mock_llm(
        r".*software bounty arbiter.*",
        json.dumps({"verdict": "PARTIAL", "score": 60, "rationale": "Initially partial."}),
    )

    direct_vm.sender = direct_bob
    sid = c.evaluate_submission("ve-proof", 184, HEAD_SHA)
    assert c.get_submission(sid)["payout_units"] == 500

    direct_vm.sender = direct_charlie
    assert c.dispute_verdict(sid, "Still partial on re-check.") == "UPHELD"
    with direct_vm.expect_revert("already been disputed"):
        c.dispute_verdict(sid, "Second dispute blocked.")

    direct_vm.sender = direct_bob
    sid2 = c.evaluate_submission("ve-proof", 184, HEAD_SHA)
    direct_vm.clear_mocks()
    direct_vm.mock_web(r".*pull/184\.patch.*", {"status": 200, "body": VALID_PATCH})
    direct_vm.mock_llm(
        r".*software bounty arbiter.*",
        json.dumps({"verdict": "APPROVED", "score": 92, "rationale": "All criteria met."}),
    )
    direct_vm.sender = direct_charlie
    assert c.dispute_verdict(sid2, "Proof actually covers every requirement.") == "OVERTURNED"
    s2 = c.get_submission(sid2)
    assert s2["verdict"] == "APPROVED"
    assert s2["payout_units"] == 1000
    assert c.get_summary_stats()["total_overturns"] == 1
