"""Guards for Android Gradle build cache and parallel test configuration.

Build caching and parallel project execution stay enabled in gradle.properties
while configuration cache stays off because app/build.gradle.kts reads version
and signing environment variables at configuration time. Unit Test tasks run
across parallel JVM forks and declare their cross-language output directory and
external file inputs so cached runs restore fixtures and invalidate on edits.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
GRADLE_PROPERTIES = REPO / "agent/android/gradle.properties"
APP_BUILD_GRADLE = REPO / "agent/android/app/build.gradle.kts"


def _gradle_properties() -> dict[str, str]:
    props: dict[str, str] = {}
    for raw in GRADLE_PROPERTIES.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, _, value = line.partition("=")
        props[key.strip()] = value.strip()
    return props


def _app_build_gradle() -> str:
    return APP_BUILD_GRADLE.read_text(encoding="utf-8")


def test_gradle_properties_enables_caching_and_parallel_execution() -> None:
    props = _gradle_properties()

    assert props.get("org.gradle.caching") == "true"
    assert props.get("org.gradle.parallel") == "true"
    assert props.get("org.gradle.configuration-cache", "false") == "false"


def test_gradle_properties_preserves_existing_defaults() -> None:
    props = _gradle_properties()

    assert props.get("org.gradle.jvmargs") == "-Xmx2048m"
    assert props.get("android.useAndroidX") == "true"
    assert props.get("kotlin.code.style") == "official"


def test_app_build_gradle_configures_parallel_test_forks() -> None:
    text = _app_build_gradle()

    assert re.search(
        r"maxParallelForks\s*=\s*\(Runtime\.getRuntime\(\)\.availableProcessors\(\)\s*/\s*2\)\.coerceAtLeast\(1\)",
        text,
    )


def test_app_build_gradle_declares_cross_language_test_output() -> None:
    text = _app_build_gradle()

    assert 'outputs.dir(layout.buildDirectory.dir("cross-language"))' in text


def _has_relative_file_input(text: str, path: str) -> bool:
    lines = [line.strip() for line in text.splitlines()]
    for idx, line in enumerate(lines):
        if not (line.startswith("inputs.file(") and path in line):
            continue
        chain = [line]
        for cont in lines[idx + 1 :]:
            if not cont.startswith("."):
                break
            chain.append(cont)
        if any(".withPathSensitivity(PathSensitivity.RELATIVE)" in part for part in chain):
            return True
    return False


def test_app_build_gradle_declares_external_test_inputs() -> None:
    text = _app_build_gradle()

    assert _has_relative_file_input(text, "server/muster/assets.py")
    assert _has_relative_file_input(text, "src/main/AndroidManifest.xml")
