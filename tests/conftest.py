"""Fixtures comunes para las pruebas del compilador."""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def examples_dir() -> Path:
    """Devuelve el directorio de ejemplos FWL."""
    return ROOT / "examples"


@pytest.fixture
def golden_dir() -> Path:
    """Devuelve el directorio de salidas golden."""
    return ROOT / "tests" / "golden"
