"""Unit tests for Phase 7A typed platform and local workspace adapter boundaries (`T7.2`)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from ctfshitcli.adapters import (
    BUILTIN_PLATFORM_ADAPTERS,
    CTFD_PLATFORM_CAPABILITIES,
    ChallengeCatalogSource,
    LocalWorkspaceAdapter,
    LocalWorkspaceReaderPort,
    OfflineSyncPlatformPort,
    TeamSolvesSource,
    get_builtin_platform_adapter,
)
from ctfshitcli.api_client import CTFdAPIClient
from ctfshitcli.offline_cache import OfflineCache, canonical_event_origin
from ctfshitcli.services.challenges import list_challenges_online, summarize_categories
from ctfshitcli.services.synchronization import sync_offline_cache
from ctfshitcli.workspace_manager import init_workspace

REPO_SRC = str(Path(__file__).resolve().parents[2] / "src")


class _StubPlatformAdapter:
    """Purely local, non-networking stub satisfying OfflineSyncPlatformPort."""

    def __init__(
        self,
        *,
        base_url: str = "https://stub.example.com",
        challenges: Optional[List[Dict[str, Any]]] = None,
        team_solves: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.base_url = base_url
        self._challenges = list(challenges or [])
        self._team_solves = team_solves

    async def get_challenges(self) -> List[Dict[str, Any]]:
        return list(self._challenges)

    async def get_challenge(self, challenge_id: int) -> Dict[str, Any]:
        for ch in self._challenges:
            if ch.get("id") == challenge_id:
                return dict(ch)
        raise KeyError(challenge_id)

    async def get_team_solves(self) -> Optional[Dict[str, Any]]:
        return self._team_solves


@pytest.mark.unit
def test_ctfd_api_client_and_stub_conform_to_platform_protocols() -> None:
    """Both CTFdAPIClient and local StubPlatformAdapter satisfy platform Protocols."""
    client = CTFdAPIClient(base_url="https://ctf.example.com", api_token="ctfd_stub_token")
    stub = _StubPlatformAdapter()

    for impl in (client, stub):
        assert isinstance(impl, ChallengeCatalogSource)
        assert isinstance(impl, TeamSolvesSource)
        assert isinstance(impl, OfflineSyncPlatformPort)

    desc = get_builtin_platform_adapter("CTFd")
    assert desc.platform_id == "ctfd"
    assert desc.capabilities == CTFD_PLATFORM_CAPABILITIES
    assert desc in BUILTIN_PLATFORM_ADAPTERS
    with pytest.raises(KeyError, match="Unknown built-in platform adapter"):
        get_builtin_platform_adapter("nonexistent")


@pytest.mark.unit
async def test_services_work_with_non_networking_stub_platform_adapter(tmp_path: Path) -> None:
    """sync_offline_cache, list_challenges_online, and summarize_categories operate on StubPlatformAdapter."""
    ws = tmp_path / "ws_stub"
    ws.mkdir()
    url = "https://stub.example.com"
    init_workspace(ws, url, "ctfd_CANARY_ADAPTER_TOK", "StubCTF")

    stub = _StubPlatformAdapter(
        base_url=url,
        challenges=[
            {"id": 1, "name": "Alpha", "category": "web", "value": 100, "solved_by_me": True},
            {"id": 2, "name": "Beta", "category": "crypto", "value": 250, "solved_by_me": False},
        ],
        team_solves={"solves": [{"challenge_id": 1}, {"challenge_id": 2}]},
    )

    sync_res = await sync_offline_cache(
        stub,
        workspace_root=ws,
        ctf_url=url,
        ctf_name="StubCTF",
    )
    assert sync_res.cached_count == 2
    assert sync_res.team_solves_available is True
    assert sync_res.team_solve_count == 2

    online_res = await list_challenges_online(stub, category="web")
    assert len(online_res.challenges) == 1
    assert online_res.challenges[0]["name"] == "Alpha"

    summary_res = await summarize_categories(stub)
    assert summary_res.total_challenges == 2
    assert [r.category for r in summary_res.rows] == ["crypto", "web"]


@pytest.mark.unit
def test_local_workspace_adapter_is_readonly_and_satisfies_port(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """LocalWorkspaceAdapter implements LocalWorkspaceReaderPort without mutating state or leaking secrets."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    ws = tmp_path / "ws_local_adapter"
    ws.mkdir()
    url = "https://local.example.com"
    origin = canonical_event_origin(url)
    secret_tok = "ctfd_CANARY_LOCAL_ADAPTER_TOK"
    init_workspace(ws, url, secret_tok, "LocalAdapterCTF")
    with OfflineCache(ws, expected_origin=origin) as cache:
        cache.replace_snapshot(
            [{"id": 1, "name": "Alpha", "category": "web", "value": 100, "solved_by_me": False}],
            event_origin=origin,
            event_name="LocalAdapterCTF",
        )

    adapter = LocalWorkspaceAdapter()
    assert isinstance(adapter, LocalWorkspaceReaderPort)

    status_rep = adapter.get_status(cwd=ws)
    assert status_rep.exit_code == 0
    assert status_rep.cache_challenges_total == 1
    assert secret_tok not in repr(status_rep)

    list_res = adapter.list_offline_challenges(workspace_root=ws, expected_origin=origin)
    assert list_res.status == "ok"
    assert len(list_res.challenges) == 1

    diag_rep = adapter.run_diagnostics(cwd=ws)
    assert diag_rep.exit_code == 0

    prof_res = adapter.list_profiles()
    assert prof_res.profiles == ()
    assert prof_res.active_profile is None
    assert not (ws / "ctf_client.log").exists()


@pytest.mark.unit
def test_adapters_module_import_isolation() -> None:
    """ctfshitcli.adapters has zero heavy imports and is not imported at CLI startup."""
    probe = (
        "import sys, ctfshitcli.adapters; "
        "heavy = [m for m in ('aiohttp', 'pydantic', 'rich', 'click', 'sqlite3', 'watchdog', 'yarl') if m in sys.modules]; "
        "sys.exit(f'heavy imports: {heavy}') if heavy else None"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe],
        env={"PYTHONPATH": REPO_SRC},
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout

    cli_probe = (
        "import sys, ctfshitcli.cli; "
        "sys.exit('adapters imported at cli startup') if 'ctfshitcli.adapters' in sys.modules else None"
    )
    proc_cli = subprocess.run(
        [sys.executable, "-c", cli_probe],
        env={"PYTHONPATH": REPO_SRC},
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc_cli.returncode == 0, proc_cli.stderr + proc_cli.stdout
