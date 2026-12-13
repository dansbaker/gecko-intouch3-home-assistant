"""Regression tests for the native AWS CRT startup guard."""

from __future__ import annotations

import importlib.util
import json
import unittest
import tomllib
from importlib.metadata import requires
from packaging.requirements import Requirement
from packaging.version import Version
from pathlib import Path

ROOT = Path(__file__).parents[1]


def _load_aws_compat_module():
    """Load the dependency-free compatibility helpers."""
    path = ROOT / "custom_components" / "gecko_intouch3" / "aws_compat.py"
    spec = importlib.util.spec_from_file_location("gecko_aws_compat_test", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


aws_compat = _load_aws_compat_module()


class _LegacyTlsContext:
    """Represent the class shape loaded from awscrt 0.32.x."""


class _CurrentTlsContext:
    """Represent the class shape loaded from awscrt 0.36.x."""

    __slots__ = ("_certificate_source",)


class AwsCompatibilityTests(unittest.TestCase):
    """Verify unsafe native runtimes are rejected before MQTT construction."""

    def test_python_314_arm64_rejects_crashing_legacy_runtime(self) -> None:
        problem = aws_compat.runtime_compatibility_error(
            installed_version="0.32.1",
            python_version=(3, 14, 0),
            machine="aarch64",
            tls_context_type=_LegacyTlsContext,
        )

        self.assertIn("unsafe", problem)
        self.assertIn("0.36.1", problem)

    def test_current_matched_runtime_is_accepted(self) -> None:
        problem = aws_compat.runtime_compatibility_error(
            installed_version="0.36.1",
            python_version=(3, 14, 0),
            machine="aarch64",
            tls_context_type=_CurrentTlsContext,
        )

        self.assertIsNone(problem)

    def test_partially_upgraded_runtime_requires_full_restart(self) -> None:
        problem = aws_compat.runtime_compatibility_error(
            installed_version="0.36.1",
            python_version=(3, 14, 0),
            machine="aarch64",
            tls_context_type=_LegacyTlsContext,
        )

        self.assertIn("full Home Assistant restart", problem)

    def test_manifest_pins_a_matched_aws_runtime(self) -> None:
        manifest = json.loads(
            (ROOT / "custom_components" / "gecko_intouch3" / "manifest.json").read_text(
                encoding="utf-8"
            )
        )

        self.assertIn("awscrt==0.38.3", manifest["requirements"])
        self.assertIn("awsiotsdk==1.31.2", manifest["requirements"])

    def test_declared_runtime_matches_sdk_and_all_install_targets(self) -> None:
        manifest = json.loads(
            (ROOT / "custom_components/gecko_intouch3/manifest.json").read_text()
        )
        project = tomllib.loads((ROOT / "pyproject.toml").read_text())
        test_requirements = (ROOT / "requirements_test.txt").read_text().splitlines()
        targets = [
            manifest["requirements"],
            project["project"]["dependencies"],
            test_requirements,
        ]
        for target in targets:
            aws = {
                r.name: r
                for line in target
                if line and not line.startswith("#")
                for r in [Requirement(line)]
                if r.name in {"awscrt", "awsiotsdk"}
            }
            self.assertEqual(set(aws), {"awscrt", "awsiotsdk"})
            self.assertEqual(str(aws["awscrt"].specifier), "==0.38.3")
            self.assertEqual(str(aws["awsiotsdk"].specifier), "==1.31.2")
            sdk_crt = next(
                Requirement(r)
                for r in requires("awsiotsdk")
                if Requirement(r).name == "awscrt"
            )
            self.assertIn(Version("0.38.3"), sdk_crt.specifier)

    def test_newer_matched_runtime_is_accepted(self) -> None:
        from awscrt.io import ClientTlsContext

        self.assertIsNone(
            aws_compat.runtime_compatibility_error(
                installed_version="0.38.3",
                python_version=(3, 14, 0),
                machine="aarch64",
                tls_context_type=ClientTlsContext,
            )
        )


if __name__ == "__main__":
    unittest.main()
