from __future__ import annotations

import base64

from neco_atproto import goals


def test_goal_catalog_lists_all_64_goals_and_66_recipes() -> None:
    assert len(goals.goal_ids()) == 64
    assert len(goals.recipe_ids()) == 66
    assert set(goals.recipes_for_goal("profile.current")) == {
        "profile.current.with-login",
        "profile.current.with-session",
    }
    assert goals.recipes_for_goal("video.status") == ("video.upload.status",)


def test_single_site_resolve_handle_goal_executes_through_necoherence() -> None:
    seen: list[goals.SiteCall] = []

    def dispatch(call: goals.SiteCall) -> goals.SiteOutcome:
        seen.append(call)
        assert call.operation == "com.atproto.identity.resolveHandle"
        assert call.params == {"handle": "alice.test"}
        return goals.SiteOutcome.success({"did": "did:plc:alice"})

    result = goals.execute_recipe(
        "com.atproto.identity.resolveHandle.default",
        {"operation.params": {"handle": "alice.test"}},
        dispatch,
    )
    assert isinstance(result, goals.GoalSuccess)
    assert result.value == {"did": "did:plc:alice"}
    assert len(seen) == 1


def test_multi_site_profile_with_login_threads_did_between_sites() -> None:
    seen: list[str] = []

    def dispatch(call: goals.SiteCall) -> goals.SiteOutcome:
        seen.append(call.site_id)
        if call.site_id == "login":
            assert call.body == {"identifier": "alice.test", "password": "secret"}
            return goals.SiteOutcome.success(
                {
                    "did": "did:plc:alice",
                    "handle": "alice.test",
                    "accessJwt": "access-jwt",
                    "refreshJwt": "refresh-jwt",
                }
            )
        if call.site_id == "profile":
            assert call.params == {"actor": "did:plc:alice"}
            return goals.SiteOutcome.success(
                {"did": "did:plc:alice", "handle": "alice.test"}
            )
        raise AssertionError(f"unexpected site {call.site_id}")

    result = goals.execute_recipe(
        "profile.current.with-login",
        {"login.input": {"identifier": "alice.test", "password": "secret"}},
        dispatch,
    )
    assert isinstance(result, goals.GoalSuccess)
    assert result.value == {"did": "did:plc:alice", "handle": "alice.test"}
    assert seen == ["login", "profile"]


def test_four_site_video_upload_status_goal_executes_end_to_end() -> None:
    seen: list[str] = []

    def dispatch(call: goals.SiteCall) -> goals.SiteOutcome:
        seen.append(call.site_id)
        if call.site_id == "login":
            return goals.SiteOutcome.success(
                {
                    "did": "did:plc:alice",
                    "handle": "alice.test",
                    "accessJwt": "access-jwt",
                    "refreshJwt": "refresh-jwt",
                }
            )
        if call.site_id == "service-auth":
            return goals.SiteOutcome.success({"token": "service-token"})
        if call.site_id == "upload":
            return goals.SiteOutcome.success(
                {
                    "jobStatus": {
                        "jobId": "job-42",
                        "did": "did:plc:alice",
                        "state": "JOB_STATE_CREATED",
                    }
                }
            )
        if call.site_id == "status":
            assert call.params == {"jobId": "job-42"}
            return goals.SiteOutcome.success(
                {
                    "jobStatus": {
                        "jobId": "job-42",
                        "did": "did:plc:alice",
                        "state": "JOB_STATE_COMPLETED",
                    }
                }
            )
        raise AssertionError(f"unexpected site {call.site_id}")

    result = goals.execute_recipe(
        "video.upload.status",
        {
            "login.input": {"identifier": "alice.test", "password": "secret"},
            "service-auth.params": {
                "aud": "did:web:video.example",
                "lxm": "app.bsky.video.uploadVideo",
                "exp": 1700000000,
            },
            "upload.input": {"$bytes": base64.b64encode(b"video-bytes").decode("ascii")},
        },
        dispatch,
    )
    assert isinstance(result, goals.GoalSuccess)
    assert result.value["jobId"] == "job-42"
    assert result.value["state"] == "JOB_STATE_COMPLETED"
    assert seen == ["login", "service-auth", "upload", "status"]


def test_invalid_input_fails_before_any_site_dispatch_and_declared_failure_propagates() -> None:
    calls = 0

    def never_called(_call: goals.SiteCall) -> goals.SiteOutcome:
        nonlocal calls
        calls += 1
        raise AssertionError("must not dispatch")

    invalid = goals.execute_recipe(
        "profile.current.with-session",
        {"selected-did": "not-a-did"},
        never_called,
    )
    assert isinstance(invalid, goals.GoalExecutionFailure)
    assert calls == 0

    declared = goals.execute_recipe(
        "profile.current.with-login",
        {"login.input": {"identifier": "alice.test", "password": "secret"}},
        lambda _call: goals.SiteOutcome.error("AccountTakedown", {"error": "AccountTakedown", "message": "taken down"}),
    )
    assert isinstance(declared, goals.GoalDeclaredFailure)
    assert declared.embedding == "login:error:AccountTakedown:error"
    assert declared.value == {"error": "AccountTakedown", "message": "taken down"}
