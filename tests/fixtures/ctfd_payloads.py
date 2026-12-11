"""Deterministic synthetic CTFd API response payloads."""

from __future__ import annotations

from typing import Any, Dict, List

CHALLENGES_LIST: List[Dict[str, Any]] = [
    {
        "id": 1,
        "name": "Easy SQLi",
        "category": "web",
        "value": 100,
        "solved_by_me": True,
        "type": "standard",
    },
    {
        "id": 2,
        "name": "RSA Warmup",
        "category": "crypto",
        "value": 200,
        "solved_by_me": False,
        "type": "standard",
    },
    {
        "id": 3,
        "name": "Stack Overflow 101",
        "category": "pwn",
        "value": 300,
        "solved_by_me": False,
        "type": "standard",
    },
]

CHALLENGE_DETAILS: Dict[int, Dict[str, Any]] = {
    1: {
        "id": 1,
        "name": "Easy SQLi",
        "category": "web",
        "value": 100,
        "description": "Find the SQL injection in the login form.",
        "files": ["/files/abc123/app.zip?token=dummy"],
        "solved_by_me": True,
    },
    2: {
        "id": 2,
        "name": "RSA Warmup",
        "category": "crypto",
        "value": 200,
        "description": "Small public exponent e=3.",
        "files": [],
        "solved_by_me": False,
    },
    3: {
        "id": 3,
        "name": "Stack Overflow 101",
        "category": "pwn",
        "value": 300,
        "description": "Buffer overflow without canary.",
        "solved_by_me": False,
    },
}

HINTS_BY_CHALLENGE: Dict[int, List[Dict[str, Any]]] = {
    2: [
        {"id": 10, "challenge_id": 2, "cost": 0, "content": "Check cube root of c."},
        {"id": 11, "challenge_id": 2, "cost": 50, "content": None},
    ],
    3: [],
}

HINTS_BY_ID: Dict[int, Dict[str, Any]] = {
    10: {"id": 10, "challenge_id": 2, "cost": 0, "content": "Check cube root of c."},
    11: {"id": 11, "challenge_id": 2, "cost": 50, "content": None},
}

UNLOCKED_HINT_11: Dict[str, Any] = {
    "id": 11,
    "challenge_id": 2,
    "cost": 50,
    "content": "No padding was used on m.",
}

SCOREBOARD_DATA: List[Dict[str, Any]] = [
    {"pos": 1, "account_id": 1, "name": "AlphaTeam", "score": 600, "solves": [1, 2, 3]},
    {"pos": 2, "account_id": 2, "name": "BetaSquad", "score": 300, "solves": [1, 2]},
    {"pos": 3, "account_id": 3, "name": "GammaCrew", "score": 100, "solves": [1]},
]

USER_ME: Dict[str, Any] = {
    "id": 42,
    "name": "synthetic_player",
    "email": "player@ctf.example.invalid",
    "team_id": 2,
}

TEAM_ME: Dict[str, Any] = {
    "id": 2,
    "name": "BetaSquad",
    "score": 300,
    "solves": [{"challenge_id": 1}, {"challenge_id": 2}],
}


def attempt_response(status: str, message: str) -> Dict[str, Any]:
    """Build a synthetic POST /api/v1/challenges/attempt response."""
    return {
        "success": True,
        "data": {
            "status": status,
            "message": message,
        },
    }
