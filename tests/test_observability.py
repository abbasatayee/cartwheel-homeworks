"""Authentication tests for the Homework 2 endpoint. Offline: no model, Docker, or Langfuse."""

from __future__ import annotations

import pytest
from fastapi import HTTPException

from server import app as server_app


def test_session_rejects_role_that_differs_from_database(world: dict) -> None:
    server_app._SESSIONS.clear()
    with pytest.raises(HTTPException) as exc:
        server_app.create_session(server_app.SessionCreate(user_id=1, role="support"))
    assert exc.value.status_code == 403
    assert not server_app._SESSIONS


def test_token_for_one_session_cannot_authorize_another(world: dict) -> None:
    server_app._SESSIONS.clear()
    first = server_app.create_session(server_app.SessionCreate(user_id=1, role="shopper"))
    second = server_app.create_session(server_app.SessionCreate(user_id=2, role="shopper"))
    header = f"Bearer {first['token']}"

    assert server_app._authorize(first["session_id"], header).user_id == 1
    with pytest.raises(HTTPException) as exc:
        server_app._authorize(second["session_id"], header)
    assert exc.value.status_code == 403
