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


def _runtime_without_bytecode():
    head, tail = sample().split("AS runtime", 1)
    updated, count = re.subn(r"[ \t]+PYTHONDONTWRITEBYTECODE=1[ \t]*\\\n", "", tail, count=1)
    assert count == 1
    return head + "AS runtime" + updated


@pytest.mark.parametrize("snippet", [
    'ARG PREFIX=""\nARG PREFIX1=0\nENV PYTHONDONTWRITEBYTECODE="$PREFIX"1',
    'ARG PREFIX=\nARG PREFIX1=0\nENV PYTHONDONTWRITEBYTECODE="$PREFIX"1',
    'ARG PREFIX=""\nARG PREFIX1=0\nENV PYTHONDONTWRITEBYTECODE=$PREFIX"1"',
    "ARG PREFIX=\"\"\nARG PREFIX1=0\nENV PYTHONDONTWRITEBYTECODE=$PREFIX'1'",
    'ARG PREFIX=""\nARG PREFIX1=0\nARG VAL="$PREFIX"1\nENV PYTHONDONTWRITEBYTECODE=$VAL',
    "ARG VAL=1\nENV NOTE='don'\\''t' PYTHONDONTWRITEBYTECODE=\"$VAL\"",
])
def test_quote_boundaries_preserved_for_valid_expansions(tmp_path, snippet):
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(_runtime_without_bytecode() + "\n" + snippet + "\n", encoding="utf-8")
    validator.validate_dockerfile_hardening(dockerfile)


@pytest.mark.parametrize("snippet", [
    'ARG PREFIX=0\nARG PREFIX1=1\nENV PYTHONDONTWRITEBYTECODE="$PREFIX"1',
    'ARG VAL=1\nARG VAL0=1\nENV PYTHONDONTWRITEBYTECODE="$VAL"0',
    'ARG PREFIX=0\nARG PREFIX1=1\nARG VAL="$PREFIX"1\nENV PYTHONDONTWRITEBYTECODE=$VAL',
    r'ARG BYTECODE=1' + "\n" + r'ENV PYTHONDONTWRITEBYTECODE="\$BYTECODE"',
    r'ARG BYTECODE=1' + "\n" + r'ENV PYTHONDONTWRITEBYTECODE="\\$BYTECODE"',
])
def test_quote_boundaries_reject_misbound_or_escaped_values(tmp_path, snippet):
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(sample() + "\n" + snippet + "\n", encoding="utf-8")
    with pytest.raises(validator.ManifestValidationError, match="PYTHONDONTWRITEBYTECODE"):
        validator.validate_dockerfile_hardening(dockerfile)


def test_from_preserves_quote_boundaries_during_expansion(tmp_path):
    base = "ARG P=\"\"\nARG Ppython=unpinned\n" + sample().replace(
        "FROM ${PYTHON_BASE} AS runtime",
        'FROM "$P""$PYTHON_BASE" AS runtime',
    )
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(base, encoding="utf-8")
    validator.validate_dockerfile_hardening(dockerfile)


@pytest.mark.parametrize("snippet", [
    "ARG KEY=PYTHONDONTWRITEBYTECODE\nENV $KEY=0",
    "ARG KEY=PYTHONDONTWRITEBYTECODE\nENV ${KEY}=0",
    'ARG KEY=PYTHONDONTWRITEBYTECODE\nENV "$KEY"=0',
    'ARG PREFIX=PYTHONDONTWRITE\nARG PREFIXBYTECODE=OTHER\nENV "$PREFIX"BYTECODE=0',
    "ARG PREFIX=PYTHONDONTWRITE\nENV \"$PREFIX\"'BYTECODE'=0",
    "ARG KEY=PYTHONDONTWRITEBYTECODE\nENV $KEY 0",
    "ARG KEY=PYTHONDONTWRITEBYTECODE\nENV KEY=OTHER $KEY=0",
    "ARG KEY=OTHER\nENV KEY=PYTHONDONTWRITEBYTECODE\nENV $KEY=0",
])
def test_env_key_expansion_catches_variable_derived_overrides(tmp_path, snippet):
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(sample() + "\n" + snippet + "\n", encoding="utf-8")
    with pytest.raises(validator.ManifestValidationError, match="PYTHONDONTWRITEBYTECODE"):
        validator.validate_dockerfile_hardening(dockerfile)


@pytest.mark.parametrize("snippet", [
    "ARG KEY=OTHER\nENV KEY=PYTHONDONTWRITEBYTECODE $KEY=0",
    "ARG KEY=PYTHONDONTWRITEBYTECODE\nENV KEY=OTHER\nENV $KEY=0",
])
def test_env_key_expansion_uses_original_instruction_scope(tmp_path, snippet):
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(sample() + "\n" + snippet + "\n", encoding="utf-8")
    validator.validate_dockerfile_hardening(dockerfile)


def test_env_key_expansion_accepts_subsequent_valid_assignment(tmp_path):
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(
        _runtime_without_bytecode() + "\nENV KEY=PYTHONDONTWRITEBYTECODE\nENV $KEY=1\n",
        encoding="utf-8",
    )
    validator.validate_dockerfile_hardening(dockerfile)


@pytest.mark.parametrize("snippet", [
    "ENV $UNSET=0",
    "ENV ${UNSET}PYTHONDONTWRITEBYTECODE=0",
    "ARG UNSET\nENV $UNSET=0",
    "ARG KEY=PYTHONDONTWRITEBYTECODE\nENV KEY=$UNSET\nENV $KEY=0",
    "ENV KEY=PYTHONDONTWRITEBYTECODE $KEY=0",
    "ENV $UNSET 0",
    'ARG KEY=PYTHONDONTWRITEBYTECODE\nENV "$KEY" 0',
    "ENV ${UNSET:-PYTHONDONTWRITEBYTECODE}=0",
    "ENV $1PYTHONDONTWRITEBYTECODE=0",
    "ARG BYTECODE=1\nENV PYTHONDONTWRITEBYTECODE=${BYTECODE:-1}",
])
def test_env_rejects_unresolved_or_unsupported_keys(tmp_path, snippet):
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(sample() + "\n" + snippet + "\n", encoding="utf-8")
    with pytest.raises(validator.ManifestValidationError):
        validator.validate_dockerfile_hardening(dockerfile)


@pytest.mark.parametrize("entrypoint", [
    "ENTRYPOINT # comment only",
    "ENTRYPOINT #comment",
    "ENTRYPOINT # /opt/venv/bin/python -m quorumproof_verify.cli mcp",
    "ENTRYPOINT #",
    "ENTRYPOINT # unclosed 'quote",
    'ENTRYPOINT "" # comment',
    "ENTRYPOINT ; # comment",
])
def test_comment_only_shell_entrypoints_are_rejected(tmp_path, entrypoint):
    dockerfile = tmp_path / "Dockerfile"
    replaced = sample().replace(
        'ENTRYPOINT ["/opt/venv/bin/python", "-m", "quorumproof_verify.cli", "mcp"]',
        entrypoint,
    )
    dockerfile.write_text(replaced, encoding="utf-8")
    with pytest.raises(validator.ManifestValidationError, match="ENTRYPOINT"):
        validator.validate_dockerfile_hardening(dockerfile)

    # A trailing comment-only ENTRYPOINT also resets an earlier valid ENTRYPOINT.
    dockerfile.write_text(sample() + "\n" + entrypoint + "\n", encoding="utf-8")
    with pytest.raises(validator.ManifestValidationError, match="ENTRYPOINT"):
        validator.validate_dockerfile_hardening(dockerfile)


@pytest.mark.parametrize("entrypoint", [
    "ENTRYPOINT /opt/venv/bin/python -m quorumproof_verify.cli mcp # trailing comment",
    "ENTRYPOINT /opt/venv/bin/python -m quorumproof_verify.cli mcp # comment with 'unclosed",
    'ENTRYPOINT /opt/venv/bin/python -c "print(\'#ok\')"',
    "ENTRYPOINT /opt/venv/bin/python arg#1",
])
def test_valid_shell_entrypoints_with_hash_or_trailing_comment_pass(tmp_path, entrypoint):
    dockerfile = tmp_path / "Dockerfile"
    replaced = sample().replace(
        'ENTRYPOINT ["/opt/venv/bin/python", "-m", "quorumproof_verify.cli", "mcp"]',
        entrypoint,
    )
    dockerfile.write_text(replaced, encoding="utf-8")
    validator.validate_dockerfile_hardening(dockerfile)
