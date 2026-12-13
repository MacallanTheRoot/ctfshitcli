"""Unit tests for bounded incremental JSON serialization (PR #7 4898577739)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterator

import pytest

from ctfshitcli import security, submission_history, workspace_manager


@pytest.mark.unit
def test_encode_bounded_json_stops_early_and_counts_utf8_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    emitted_chunks = 0
    orig_encoder_cls = json.JSONEncoder

    class _CountingEncoder(orig_encoder_cls):
        def iterencode(self, o: Any, _one_shot: bool = False) -> Iterator[str]:
            nonlocal emitted_chunks
            for chunk in super().iterencode(o, _one_shot=_one_shot):
                emitted_chunks += 1
                yield chunk

    monkeypatch.setattr(security.json, "JSONEncoder", _CountingEncoder)

    items = [f"item-{i}" for i in range(20)]
    with pytest.raises(ValueError, match="exceeds size limit"):
        security.encode_bounded_json(items, max_bytes=40, indent=2)

    total_full_chunks = len(list(orig_encoder_cls(indent=2).iterencode(items)))
    assert 0 < emitted_chunks < total_full_chunks

    # Multibyte UTF-8 characters are counted in encoded bytes, not str len
    multibyte = {"k": "é" * 20}  # 20 chars -> 40 UTF-8 bytes
    with pytest.raises(ValueError, match="exceeds size limit"):
        security.encode_bounded_json(multibyte, max_bytes=35, indent=None, ensure_ascii=False)


@pytest.mark.unit
def test_encode_bounded_json_handles_recursion_and_preserves_state_files(
    temp_workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Self-referential / cyclic structure translates to ValueError without crashing
    cyclic: dict[str, Any] = {}
    cyclic["self"] = cyclic
    with pytest.raises(ValueError):
        security.encode_bounded_json(cyclic, max_bytes=4096)

    # Explicit RecursionError inside JSONEncoder.iterencode translates to ValueError
    class _RecursionEncoder(json.JSONEncoder):
        def iterencode(self, o: Any, _one_shot: bool = False) -> Iterator[str]:
            raise RecursionError("simulated deep nesting")

    with monkeypatch.context() as mp:
        mp.setattr(security.json, "JSONEncoder", _RecursionEncoder)
        with pytest.raises(ValueError, match="JSON nesting too deep"):
            security.encode_bounded_json({"a": 1}, max_bytes=4096)

    # 1. .ctf_config.json preserves original bytes on oversized write
    cfg_path = temp_workspace / ".ctf_config.json"
    orig_cfg = cfg_path.read_bytes()
    with pytest.raises(ValueError, match="exceeds size limit"):
        security.write_secure_json_file(cfg_path, {"big": "x" * 200}, max_bytes=64)
    assert cfg_path.read_bytes() == orig_cfg
    assert list(temp_workspace.glob("*.tmp")) == []

    # 2. .challenge.json preserves original bytes on oversized add_challenge / update_challenge_meta
    chal_dir = workspace_manager.add_challenge(
        "web/bounded-meta", challenge_id=12, points=100, workspace_root=temp_workspace
    )["root"]
    meta_path = chal_dir / ".challenge.json"
    nested: Any = "leaf"
    for _ in range(15):
        nested = [nested]
    workspace_manager.update_challenge_meta(chal_dir, ext=nested)
    orig_meta = meta_path.read_bytes()

    with monkeypatch.context() as mp:
        mp.setattr(workspace_manager, "MAX_META_JSON_BYTES", 128)
        with pytest.raises(ValueError, match="exceeds size limit"):
            workspace_manager.add_challenge(
                "web/bounded-meta", challenge_id=12, points=100, workspace_root=temp_workspace
            )
    assert meta_path.read_bytes() == orig_meta
    assert list(chal_dir.glob("*.tmp")) == []

    # 3. attempts.json preserves original bytes on oversized log_attempt
    assert submission_history.log_attempt(chal_dir, 12, "bounded-meta", "flag{1}", "incorrect", "No") is True
    attempts_path = chal_dir / submission_history.ATTEMPTS_FILENAME
    orig_attempts = attempts_path.read_bytes()
    with monkeypatch.context() as mp:
        mp.setattr(submission_history, "MAX_ATTEMPTS_JSON_BYTES", 128)
        assert submission_history.log_attempt(chal_dir, 12, "bounded-meta", "flag{2}", "correct", "Yes") is False
    assert attempts_path.read_bytes() == orig_attempts
    assert list(chal_dir.glob("*.tmp")) == []


@pytest.mark.unit
def test_encode_bounded_json_preflight_bounds_oversized_scalar_allocation() -> None:
    """PR #8 4900135156: Oversized string scalar is rejected before allocating UTF-8/JSON copy."""
    import tracemalloc

    big = "é" * 2_000_000
    tracemalloc.start()
    try:
        with pytest.raises(ValueError, match="exceeds size limit"):
            security.encode_bounded_json({"ext": big}, max_bytes=64)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert peak < 512 * 1024
    # Valid payload within budget encodes normally
    encoded = security.encode_bounded_json({"ext": "ok"}, max_bytes=64, indent=None)
    assert encoded == '{"ext": "ok"}'


@pytest.mark.unit
def test_encode_bounded_json_allows_shared_containers_and_rejects_cycles() -> None:
    shared = {"x": 1}
    encoded = security.encode_bounded_json({"a": shared, "b": shared}, max_bytes=512, indent=None)
    assert '"a":{"x":1}' in encoded or '"a": {"x": 1}' in encoded

    cyc: dict[str, object] = {}
    cyc["self"] = cyc
    with pytest.raises(ValueError, match="Circular reference"):
        security.encode_bounded_json(cyc, max_bytes=512)
