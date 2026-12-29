"""Offline Docker catalog integrity and Dockerfile parser regression cases."""

from pathlib import Path
import importlib.util
import re
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOCKER = ROOT / "deploy" / "docker-mcp"
SPEC = importlib.util.spec_from_file_location("docker_checks", ROOT / "scripts" / "validate_mcp_manifests.py")
assert SPEC is not None and SPEC.loader is not None
validator = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = validator
SPEC.loader.exec_module(validator)


def sample():
    # Exercise the builtin parser independently of the deployment's frontend policy.
    return re.sub(r"^# syntax=.*\n", "", (DOCKER / "Dockerfile").read_text(encoding="utf-8"))


@pytest.mark.parametrize("directive", [
    "# syntax=docker/dockerfile:1.7", "# SYNTAX = frontend:1", "# syntax=frontend@sha256:" + "1" * 64,
])
def test_external_frontends_are_not_approved(directive):
    with pytest.raises(validator.ManifestValidationError, match="syntax"):
        validator.parse_dockerfile_instructions(directive + "\n" + sample())


def test_continuations_preserve_only_explicit_whitespace():
    instructions = validator.parse_dockerfile_instructions(
        "US\\\nER 655\\\n32:65532\nRUN one \\\n  two\nRUN literal\\\\\nUSER 42\n"
    )
    assert instructions == [("USER", "65532:65532"), ("RUN", "one   two"), ("RUN", r"literal\\"), ("USER", "42")]


@pytest.mark.parametrize("header", ["ENV MESSAGE=<<END", "LABEL note=<<END", 'RUN echo "<<END"'])
def test_literal_marker_preserves_next_instruction(header):
    parsed = validator.parse_dockerfile_instructions(header + "\nUSER 42\n")
    assert parsed[-1] == ("USER", "42")


@pytest.mark.parametrize("header", ["COPY <<EOF /x", "ADD <<'EOF' /x", "RUN <<-EOF"])
def test_explicit_heredocs_have_a_bounded_body(header):
    parsed = validator.parse_dockerfile_instructions(header + "\nUSER 0\nEOF\nUSER 42\n")
    assert [arg for name, arg in parsed if name == "USER"] == ["42"]


@pytest.mark.parametrize("header", ["RUN << EOF", "RUN cat<<EOF", "COPY <<EOF; /x"])
def test_ambiguous_heredocs_are_refused(header):
    with pytest.raises(validator.ManifestValidationError, match="heredoc"):
        validator.parse_dockerfile_instructions(header + "\nplain\nEOF\n")


def test_physical_lines_checked_before_newline_conversion(tmp_path):
    df = tmp_path / "Dockerfile"
    df.write_bytes(sample().replace("\n", "\r\n").encode())
    validator.validate_dockerfile_hardening(df)
    df.write_bytes(sample().replace("\n", "\r", 1).encode())
    with pytest.raises(validator.ManifestValidationError, match="bare CR"):
        validator.validate_dockerfile_hardening(df)


def test_arg_scope_is_local_to_a_stage(tmp_path):
    df = tmp_path / "Dockerfile"
    base = "ARG NO_WRITE=1\n" + sample()
    base = base.replace("USER 65532:65532", "ENV PYTHONDONTWRITEBYTECODE=${NO_WRITE}\nUSER 65532:65532")
    with pytest.raises(validator.ManifestValidationError, match="PYTHONDONTWRITEBYTECODE"):
        df.write_text(base.replace("AS builder", "AS builder\nARG NO_WRITE"), encoding="utf-8")
        validator.validate_dockerfile_hardening(df)
    df.write_text(base.replace("AS runtime", "AS runtime\nARG NO_WRITE"), encoding="utf-8")
    validator.validate_dockerfile_hardening(df)
    df.write_text(base.replace("AS runtime", "AS runtime\nARG NO_WRITE=0"), encoding="utf-8")
    with pytest.raises(validator.ManifestValidationError, match="PYTHONDONTWRITEBYTECODE"):
        validator.validate_dockerfile_hardening(df)


@pytest.mark.parametrize("field, value", [
    ("project", "https://example.invalid/unrelated"), ("commit", "a" * 40), ("branch", "other"),
])
def test_source_is_bound_to_reviewed_revision(tmp_path, field, value):
    text = (DOCKER / "server.yaml").read_text(encoding="utf-8")
    altered, count = re.subn(rf"(?m)^  {field}: .+$", f"  {field}: {value}", text)
    assert count == 1
    path = tmp_path / "server.yaml"
    path.write_text(altered, encoding="utf-8")
    (tmp_path / "Dockerfile").write_bytes((DOCKER / "Dockerfile").read_bytes())
    with pytest.raises(validator.ManifestValidationError, match="source"):
        validator.validate_docker_server_yaml(path)


def test_local_dockerfile_must_match_reviewed_source(tmp_path):
    path = tmp_path / "server.yaml"
    path.write_bytes((DOCKER / "server.yaml").read_bytes())
    (tmp_path / "Dockerfile").write_bytes((DOCKER / "Dockerfile").read_bytes() + b"\n# different build\n")
    with pytest.raises(validator.ManifestValidationError, match="Dockerfile"):
        validator.validate_docker_server_yaml(path)


@pytest.mark.parametrize("assignment", [
    "ENV PYTHONDONTWRITEBYTECODE='$BYTECODE'",
    r"ENV PYTHONDONTWRITEBYTECODE=\$BYTECODE",
    "ARG DISABLE='$BYTECODE'\nENV PYTHONDONTWRITEBYTECODE=$DISABLE",
    "ENV BYTECODE=0\nENV PYTHONDONTWRITEBYTECODE=$BYTECODE",
])
def test_arg_expansion_requires_an_effective_value(tmp_path, assignment):
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(sample() + "\nARG BYTECODE=1\n" + assignment + "\n", encoding="utf-8")
    with pytest.raises(validator.ManifestValidationError, match="PYTHONDONTWRITEBYTECODE"):
        validator.validate_dockerfile_hardening(dockerfile)


def test_reviewed_dockerfile_works_on_crlf_checkout(tmp_path):
    yaml = tmp_path / "server.yaml"
    yaml.write_bytes((DOCKER / "server.yaml").read_bytes())
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_bytes(sample().replace("\n", "\r\n").encode())
    validator.validate_docker_server_yaml(yaml)
    validator.validate_dockerfile_hardening(dockerfile)
