"""Tests des versions fixées et des réglages Gemini par défaut."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from triad.config import get_settings
from triad.reporting.renderers import render_terraform_remediation_hcl

ROOT = Path(__file__).resolve().parents[1]


def _requirements(name: str) -> list[str]:
    lines = (ROOT / name).read_text("utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.startswith(("#", "-r"))]


def test_dependencies_are_pinned_and_identical_in_both_files() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]
    runtime = _requirements("requirements.txt")
    dev = _requirements("requirements-dev.txt")

    for spec in [*runtime, *dev, *project["dependencies"], *project["optional-dependencies"]["dev"]]:
        assert re.fullmatch(r"[A-Za-z0-9_.-]+(\[[a-z]+\])?==[0-9][0-9A-Za-z.]*", spec), spec

    assert sorted(runtime) == sorted(project["dependencies"])
    assert set(dev) <= set(project["optional-dependencies"]["dev"])


def test_default_gemini_settings_are_the_same_everywhere(monkeypatch) -> None:
    for name in ("GEMINI_MODEL", "GEMINI_FALLBACK_MODEL", "VERTEX_LOCATION"):
        monkeypatch.delenv(name, raising=False)
    settings = get_settings()

    # gemini-2.5-flash est retiré depuis le 20 octobre 2026, et les modèles qui le remplacent
    # ne sont pas servis à Paris (europe-west9).
    assert not settings.gemini_model.startswith("gemini-2.")
    assert not settings.gemini_fallback_model.startswith("gemini-2.")
    assert settings.gemini_fallback_model != settings.gemini_model

    declared = {
        ".env.example": (r"^GEMINI_MODEL=(\S+)", r"^VERTEX_LOCATION=(\S+)"),
        "Makefile": (r"^GEMINI_MODEL\s*\?=\s*(\S+)", r"^VERTEX_LOCATION\s*\?=\s*(\S+)"),
        "cloudbuild.yaml": (r"^  _GEMINI_MODEL: (\S+)", r"^  _VERTEX_LOCATION: (\S+)"),
        "infra/terraform/terraform.tfvars.example": (
            r'^gemini_model\s*=\s*"([^"]+)"',
            r'^vertex_location\s*=\s*"([^"]+)"',
        ),
        "infra/terraform/variables.tf": (
            r'variable "gemini_model" \{[^}]*?default\s*=\s*"([^"]+)"',
            r'variable "vertex_location" \{[^}]*?default\s*=\s*"([^"]+)"',
        ),
    }
    for path, patterns in declared.items():
        if not (ROOT / path).is_file():  # infra/ et .env.example ne sont pas envoyés à Cloud Build
            continue
        text = (ROOT / path).read_text("utf-8")
        found = [re.search(pattern, text, re.MULTILINE) for pattern in patterns]
        assert all(found), path
        assert [m.group(1) for m in found if m] == [settings.gemini_model, settings.vertex_location], path


def test_remediation_terraform_keeps_a_real_region() -> None:
    def region_for(vertex_location: str) -> str:
        hcl = render_terraform_remediation_hcl(
            session_id="s",
            active_mode="APRES",
            slot={},
            syn={},
            chain_info={"valide": True},
            head_hash="0" * 64,
            region=vertex_location,
        )
        match = re.search(r'variable "region" \{[^}]*?default\s*=\s*"([^"]+)"', hcl)
        assert match
        return match.group(1)

    # « global » et « eu » sont des points d'accès Vertex AI, pas des régions de stockage.
    assert region_for("global") == "europe-west9"
    assert region_for("eu") == "europe-west9"
    assert region_for("") == "europe-west9"
    assert region_for("europe-west1") == "europe-west1"
