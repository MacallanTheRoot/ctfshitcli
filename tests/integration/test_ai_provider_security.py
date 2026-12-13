"""Integration tests for AI assistant consent, payload integrity, provider auth, and bounded HTTP handling."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from ctfshitcli.ai_assistant import (
    AIAnalysisManifest,
    AIResourceLimits,
    _GeminiEndpoint,
    analyze_challenge_with_llm,
    prepare_analysis_manifest,
)
from ctfshitcli.security import parse_http_origin
from tests.fixtures.mock_gemini_server import MockGeminiServer


def _make_endpoint(server: MockGeminiServer) -> _GeminiEndpoint:
    return _GeminiEndpoint(
        origin=parse_http_origin(server.base_url),
        base_url=server.base_url,
    )


def _create_sample_challenge(tmp_path: Path) -> Path:
    chal = tmp_path / "chal"
    chal.mkdir()
    (chal / ".challenge.json").write_text(json.dumps({"id": 1, "name": "sample"}), encoding="utf-8")
    (chal / "vuln.py").write_text("def check(pw):\n    return pw == 'guest'\n", encoding="utf-8")
    (chal / "challenge.txt").write_text("Analyze vuln.py.\n", encoding="utf-8")
    (chal / ".ctf_config.json").write_text(
        json.dumps({"ctf_url": "https://ctf.example.invalid", "ctf_token": "ctfd_secret_canary_001"}),
        encoding="utf-8",
    )
    return chal


@pytest.mark.integration
async def test_ai_valid_characterization_auth_header_and_preview_payload_integrity(
    tmp_path: Path,
    mock_gemini_server: MockGeminiServer,
) -> None:
    chal = _create_sample_challenge(tmp_path)
    api_key = "AIzaSySyntheticTestKey000111222"
    mock_gemini_server.expected_api_key = api_key

    seen_sha: list[str] = []

    def confirm_and_mutate(manifest: AIAnalysisManifest) -> bool:
        seen_sha.append(manifest.payload_sha256)
        # Mutate disk after preview; transmitted payload MUST still match preview snapshot
        (chal / "vuln.py").write_text("POST_PREVIEW_MUTATION_CANARY\n", encoding="utf-8")
        (chal / "new_after_preview.py").write_text("ADDED_POST_PREVIEW\n", encoding="utf-8")
        return True

    ok = await analyze_challenge_with_llm(
        chal,
        api_key,
        confirm_callback=confirm_and_mutate,
        _endpoint=_make_endpoint(mock_gemini_server),
    )
    assert ok is True
    assert len(seen_sha) == 1
    assert len(mock_gemini_server.requests) == 2

    models_req, gen_req = mock_gemini_server.requests
    assert models_req.method == "GET"
    assert models_req.path == "/v1beta/models"
    assert "key" not in models_req.query
    assert api_key not in models_req.raw_query
    assert models_req.headers.get("x-goog-api-key") == api_key

    assert gen_req.method == "POST"
    assert gen_req.path == "/v1beta/models/gemini-2.5-pro:generateContent"
    assert "key" not in gen_req.query
    assert api_key not in gen_req.raw_query
    assert gen_req.headers.get("x-goog-api-key") == api_key

    sent_body = gen_req.raw_body.decode("utf-8")
    assert "ctfd_secret_canary_001" not in sent_body
    assert "POST_PREVIEW_MUTATION_CANARY" not in sent_body
    assert "ADDED_POST_PREVIEW" not in sent_body
    assert "def check(pw):" in sent_body


@pytest.mark.integration
async def test_dry_run_declined_cancelled_and_empty_context_make_zero_requests(
    tmp_path: Path,
    mock_gemini_server: MockGeminiServer,
) -> None:
    chal = _create_sample_challenge(tmp_path)
    api_key = "AIzaSySyntheticZeroNet000111"

    # 1. Dry-run with empty API key -> 0 requests
    ok_dry = await analyze_challenge_with_llm(
        chal,
        "",
        dry_run=True,
        _endpoint=_make_endpoint(mock_gemini_server),
    )
    assert ok_dry is True
    assert mock_gemini_server.requests == []

    # 2. Declined confirmation -> 0 requests
    ok_decline = await analyze_challenge_with_llm(
        chal,
        api_key,
        confirm_callback=lambda _m: False,
        _endpoint=_make_endpoint(mock_gemini_server),
    )
    assert ok_decline is False
    assert mock_gemini_server.requests == []

    # 3. Cancelled confirmation -> 0 requests
    def cancel_cb(_m: AIAnalysisManifest) -> bool:
        raise KeyboardInterrupt()

    ok_cancel = await analyze_challenge_with_llm(
        chal,
        api_key,
        confirm_callback=cancel_cb,
        _endpoint=_make_endpoint(mock_gemini_server),
    )
    assert ok_cancel is False
    assert mock_gemini_server.requests == []

    # 4. Empty eligible context -> 0 requests
    empty_chal = tmp_path / "empty_chal"
    empty_chal.mkdir()
    (empty_chal / ".challenge.json").write_text(json.dumps({"id": 2, "name": "empty"}), encoding="utf-8")
    (empty_chal / "binary.bin").write_bytes(b"\x00\x01\x02")
    ok_empty = await analyze_challenge_with_llm(
        empty_chal,
        api_key,
        auto_approve=True,
        _endpoint=_make_endpoint(mock_gemini_server),
    )
    assert ok_empty is False
    assert mock_gemini_server.requests == []


@pytest.mark.integration
async def test_provider_rejects_redirects_and_filters_invalid_model_identifiers(
    tmp_path: Path,
    mock_gemini_server: MockGeminiServer,
) -> None:
    chal = _create_sample_challenge(tmp_path)
    api_key = "AIzaSySyntheticRedirectKey0001"

    # 1. Redirect on model discovery must be rejected without following (verify target receives 0 requests)
    redirect_target = MockGeminiServer()
    await redirect_target.start()
    try:
        mock_gemini_server.queue_response(
            "GET",
            "/v1beta/models",
            302,
            headers={"Location": f"{redirect_target.base_url}/v1beta/models"},
        )
        ok_redir = await analyze_challenge_with_llm(
            chal,
            api_key,
            auto_approve=True,
            _endpoint=_make_endpoint(mock_gemini_server),
        )
        assert ok_redir is False
        assert len(mock_gemini_server.requests) == 1
        assert redirect_target.requests == []
    finally:
        await redirect_target.stop()

    # 2. Malicious/invalid model IDs must be filtered; only valid ID used
    mock_gemini_server.requests.clear()
    mock_gemini_server.queue_response(
        "GET",
        "/v1beta/models",
        200,
        payload={
            "models": [
                {"name": "models/../evil", "supportedGenerationMethods": ["generateContent"]},
                {"name": "models/foo?key=leak", "supportedGenerationMethods": ["generateContent"]},
                {"name": "https://evil.invalid/m", "supportedGenerationMethods": ["generateContent"]},
                {"name": "models/embed-only", "supportedGenerationMethods": ["embedContent"]},
                {"name": "models/gemini-2.5-flash", "supportedGenerationMethods": ["generateContent"]},
                {"name": "models/gemini-2.5-flash", "supportedGenerationMethods": ["generateContent"]},
            ]
        },
    )
    ok_models = await analyze_challenge_with_llm(
        chal,
        api_key,
        auto_approve=True,
        _endpoint=_make_endpoint(mock_gemini_server),
    )
    assert ok_models is True
    assert len(mock_gemini_server.requests) == 2
    assert mock_gemini_server.requests[1].path == "/v1beta/models/gemini-2.5-flash:generateContent"


@pytest.mark.integration
async def test_bounded_responses_error_sanitization_fallback_limits_and_deadlines(
    tmp_path: Path,
    mock_gemini_server: MockGeminiServer,
    capsys: pytest.CaptureFixture[str],
) -> None:
    chal = _create_sample_challenge(tmp_path)
    api_key = "AIzaSySyntheticFallbackKey0002"
    limits = AIResourceLimits(
        max_model_fallbacks=2,
        max_discovery_response_bytes=1024,
        max_generation_response_bytes=1024,
        max_error_response_bytes=256,
        total_deadline_seconds=2.0,
    )

    # 1. Oversized discovery response rejected
    mock_gemini_server.queue_response(
        "GET",
        "/v1beta/models",
        200,
        raw_body=b"{" + b" " * 2048 + b"}",
    )
    assert (
        await analyze_challenge_with_llm(
            chal,
            api_key,
            auto_approve=True,
            limits=limits,
            _endpoint=_make_endpoint(mock_gemini_server),
        )
        is False
    )

    # 2. Fallback loop capped at max_model_fallbacks=2 despite 4 models returning 429/503
    mock_gemini_server.requests.clear()
    mock_gemini_server.queue_response(
        "GET",
        "/v1beta/models",
        200,
        payload={
            "models": [
                {"name": "models/gemini-2.5-pro", "supportedGenerationMethods": ["generateContent"]},
                {"name": "models/gemini-2.5-flash", "supportedGenerationMethods": ["generateContent"]},
                {"name": "models/gemini-1.5-pro", "supportedGenerationMethods": ["generateContent"]},
                {"name": "models/gemini-1.5-flash", "supportedGenerationMethods": ["generateContent"]},
            ]
        },
    )
    mock_gemini_server.queue_response("POST", "/v1beta/models/gemini-2.5-pro:generateContent", 429)
    mock_gemini_server.queue_response("POST", "/v1beta/models/gemini-2.5-flash:generateContent", 503)
    assert (
        await analyze_challenge_with_llm(
            chal,
            api_key,
            auto_approve=True,
            limits=limits,
            _endpoint=_make_endpoint(mock_gemini_server),
        )
        is False
    )
    post_reqs = [r for r in mock_gemini_server.requests if r.method == "POST"]
    assert len(post_reqs) == 2

    # 3. Error response body with secret is sanitized and NOT printed raw
    mock_gemini_server.queue_response(
        "GET",
        "/v1beta/models",
        403,
        body=f"RAW_ERROR_BODY_SHOULD_NOT_APPEAR key={api_key}",
    )
    assert (
        await analyze_challenge_with_llm(
            chal,
            api_key,
            auto_approve=True,
            limits=limits,
            _endpoint=_make_endpoint(mock_gemini_server),
        )
        is False
    )
    captured = capsys.readouterr()
    assert api_key not in captured.out
    assert "RAW_ERROR_BODY_SHOULD_NOT_APPEAR" not in captured.out

    # 4. Cancellation propagates cleanly
    gate = asyncio.Event()
    mock_gemini_server.queue_response("GET", "/v1beta/models", 200, delay_event=gate)
    task = asyncio.create_task(
        analyze_challenge_with_llm(
            chal,
            api_key,
            auto_approve=True,
            limits=limits,
            _endpoint=_make_endpoint(mock_gemini_server),
        )
    )
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    gate.set()


@pytest.mark.integration
async def test_output_control_char_stripping_and_refusal_handling(
    tmp_path: Path,
    mock_gemini_server: MockGeminiServer,
    capsys: pytest.CaptureFixture[str],
) -> None:
    chal = _create_sample_challenge(tmp_path)
    api_key = "AIzaSySyntheticOutputKey0003"

    # Refusal response
    mock_gemini_server.queue_response(
        "POST",
        "/v1beta/models/gemini-2.5-pro:generateContent",
        200,
        payload={"promptFeedback": {"blockReason": "SAFETY"}},
    )
    assert (
        await analyze_challenge_with_llm(
            chal,
            api_key,
            auto_approve=True,
            _endpoint=_make_endpoint(mock_gemini_server),
        )
        is False
    )

    # Control characters & OSC-8 hyperlink in reply must be neutralized
    mock_gemini_server.queue_response(
        "POST",
        "/v1beta/models/gemini-2.5-pro:generateContent",
        200,
        payload={
            "candidates": [
                {
                    "content": {
                        "parts": [
                            {
                                "text": "Safe line\x1b[31mRED\x1b]8;;https://evil.invalid\x07click\x1b]8;;\x07\nSecond line"
                            }
                        ]
                    }
                }
            ]
        },
    )
    assert (
        await analyze_challenge_with_llm(
            chal,
            api_key,
            auto_approve=True,
            _endpoint=_make_endpoint(mock_gemini_server),
        )
        is True
    )
    out = capsys.readouterr().out
    assert "\x1b]" not in out
    assert "Safe line" in out
    assert "Second line" in out
    # Verify prepare_analysis_manifest helper works directly
    manifest = prepare_analysis_manifest(chal)
    assert manifest.total_files == 2


@pytest.mark.integration
async def test_provider_post_redirect_oversized_gen_deadline_malformed_json_and_truncation(
    tmp_path: Path,
    mock_gemini_server: MockGeminiServer,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from ctfshitcli.ai_assistant import _DEFAULT_GEMINI_ENDPOINT

    assert _DEFAULT_GEMINI_ENDPOINT.origin.scheme == "https"
    assert _DEFAULT_GEMINI_ENDPOINT.origin.host == "generativelanguage.googleapis.com"
    assert _DEFAULT_GEMINI_ENDPOINT.origin.port == 443

    chal = _create_sample_challenge(tmp_path)
    api_key = "AIzaSySyntheticExtraProvider004"
    limits = AIResourceLimits(
        max_generation_response_bytes=512,
        max_rendered_output_chars=25,
        total_deadline_seconds=0.5,
        generation_timeout_seconds=0.5,
    )

    # 1. Trailing-newline model ID is filtered cleanly; valid model still runs
    mock_gemini_server.queue_response(
        "GET",
        "/v1beta/models",
        200,
        payload={
            "models": [
                {"name": "models/gemini-2.5-flash\n", "supportedGenerationMethods": ["generateContent"]},
                {"name": "models/gemini-2.5-flash", "supportedGenerationMethods": ["generateContent"]},
            ]
        },
    )
    assert (
        await analyze_challenge_with_llm(
            chal, api_key, auto_approve=True, limits=limits, _endpoint=_make_endpoint(mock_gemini_server)
        )
        is True
    )
    assert mock_gemini_server.requests[-1].path == "/v1beta/models/gemini-2.5-flash:generateContent"

    # 2. POST :generateContent 302 redirect is rejected without hitting redirect destination
    post_redirect_target = MockGeminiServer()
    await post_redirect_target.start()
    try:
        mock_gemini_server.queue_response(
            "POST",
            "/v1beta/models/gemini-2.5-pro:generateContent",
            302,
            headers={"Location": f"{post_redirect_target.base_url}/v1beta/models/gemini-2.5-pro:generateContent"},
        )
        assert (
            await analyze_challenge_with_llm(
                chal, api_key, auto_approve=True, limits=limits, _endpoint=_make_endpoint(mock_gemini_server)
            )
            is False
        )
        assert post_redirect_target.requests == []
    finally:
        await post_redirect_target.stop()

    # 3. Oversized generation response rejected
    mock_gemini_server.queue_response(
        "POST",
        "/v1beta/models/gemini-2.5-pro:generateContent",
        200,
        raw_body=b"{" + b" " * 1024 + b"}",
    )
    assert (
        await analyze_challenge_with_llm(
            chal, api_key, auto_approve=True, limits=limits, _endpoint=_make_endpoint(mock_gemini_server)
        )
        is False
    )

    # 4. Malformed JSON on discovery & generation, empty models, missing candidates, finishReason SAFETY, HTTP 400
    mock_gemini_server.queue_response("GET", "/v1beta/models", 200, body="{not-json")
    assert (
        await analyze_challenge_with_llm(
            chal, api_key, auto_approve=True, limits=limits, _endpoint=_make_endpoint(mock_gemini_server)
        )
        is False
    )

    mock_gemini_server.queue_response("GET", "/v1beta/models", 200, payload={"models": []})
    assert (
        await analyze_challenge_with_llm(
            chal, api_key, auto_approve=True, limits=limits, _endpoint=_make_endpoint(mock_gemini_server)
        )
        is False
    )

    mock_gemini_server.queue_response(
        "POST", "/v1beta/models/gemini-2.5-pro:generateContent", 200, body="{bad-gen-json"
    )
    assert (
        await analyze_challenge_with_llm(
            chal, api_key, auto_approve=True, limits=limits, _endpoint=_make_endpoint(mock_gemini_server)
        )
        is False
    )

    mock_gemini_server.queue_response(
        "POST", "/v1beta/models/gemini-2.5-pro:generateContent", 200, payload={"candidates": []}
    )
    assert (
        await analyze_challenge_with_llm(
            chal, api_key, auto_approve=True, limits=limits, _endpoint=_make_endpoint(mock_gemini_server)
        )
        is False
    )

    mock_gemini_server.queue_response(
        "POST",
        "/v1beta/models/gemini-2.5-pro:generateContent",
        200,
        payload={"candidates": [{"finishReason": "SAFETY"}]},
    )
    assert (
        await analyze_challenge_with_llm(
            chal, api_key, auto_approve=True, limits=limits, _endpoint=_make_endpoint(mock_gemini_server)
        )
        is False
    )

    mock_gemini_server.queue_response(
        "POST",
        "/v1beta/models/gemini-2.5-pro:generateContent",
        400,
        body=f"BAD_REQUEST_RAW_BODY {api_key}",
    )
    assert (
        await analyze_challenge_with_llm(
            chal, api_key, auto_approve=True, limits=limits, _endpoint=_make_endpoint(mock_gemini_server)
        )
        is False
    )
    out = capsys.readouterr().out
    assert "BAD_REQUEST_RAW_BODY" not in out
    assert api_key not in out

    # 5. Output truncation at max_rendered_output_chars
    mock_gemini_server.queue_response(
        "POST",
        "/v1beta/models/gemini-2.5-pro:generateContent",
        200,
        payload={"candidates": [{"content": {"parts": [{"text": "X" * 100}]}}]},
    )
    assert (
        await analyze_challenge_with_llm(
            chal, api_key, auto_approve=True, limits=limits, _endpoint=_make_endpoint(mock_gemini_server)
        )
        is True
    )
    assert "OUTPUT TRUNCATED" in capsys.readouterr().out

    # 6. Total operation deadline expiry
    gate = asyncio.Event()
    mock_gemini_server.queue_response("GET", "/v1beta/models", 200, delay_event=gate)
    short_limits = AIResourceLimits(total_deadline_seconds=0.1, discovery_timeout_seconds=0.1)
    assert (
        await analyze_challenge_with_llm(
            chal, api_key, auto_approve=True, limits=short_limits, _endpoint=_make_endpoint(mock_gemini_server)
        )
        is False
    )
    gate.set()
