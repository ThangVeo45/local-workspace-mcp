"""Pytest configuration for LocalWorkspaceMCP test suite."""

from __future__ import annotations

import pytest


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"
