#!/usr/bin/env python3
# Copyright (c) 2026-present The qbit core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Classify pull request changes for the required merge gate."""

from __future__ import annotations

import argparse
import re
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import PurePosixPath


RELEASE_POLICY_PROFILE = "release-policy"
RPC_DOCS_PROFILE = "rpc-docs"
PUBLIC_DOCS_PROFILE = "public-docs"
GITHUB_METADATA_PROFILE = "github-metadata"
SOURCE_PROFILE = "source"

RELEASE_TRUST_DOC_RE = re.compile(r"^doc/release-trust-[^/]+[.]md$")
# The public release tools. Listed file by file: other files under
# contrib/release-process (tests stripped from public snapshots) keep the full
# source profile.
RELEASE_TOOL_PATHS = frozenset(
    {
        "contrib/release-process/README.md",
        "contrib/release-process/combine-sha256sums-signatures.py",
        "contrib/release-process/publish-local-release.sh",
        "contrib/release-process/release_staging_common.py",
        "contrib/release-process/sign-sha256sums.py",
        "contrib/release-process/stage-release-artifacts.py",
    }
)
PUBLIC_RELEASE_NOTES_RE = re.compile(r"^doc/release-notes-[^/]+[.]md$")

PUBLIC_DOCS_ROOT_FILES = frozenset(
    {
        "README.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "doc/README.md",
    }
)
PUBLIC_DOCS_PREFIXES = (
    "doc/deployment/",
    "doc/design/",
    "doc/integration/",
    "doc/performance/",
    "doc/policy/",
    "doc/reference/",
    "doc/user/",
)
# Public docs that source checks read, which classify as source so that a change to only them runs
# those checks: the vectors the specification quotes, compared by
# contrib/devtools/generate-pq-transport-vectors.py --check in the lint job, and the operator guide's
# quick start, run by test/functional/feature_pq_quickstart.py.
# ci/checks/test_pq_merge_gate_contract.py fails if a document with their markers is missing here.
CHECKED_DOCS_FILES = frozenset(
    {
        "doc/design/pq-transport.md",
        "doc/user/network/pq-transport.md",
    }
)
GITHUB_METADATA_FILES = frozenset(
    {
        ".github/PULL_REQUEST_TEMPLATE.md",
        "ci/README.md",
        "doc/development/public-branch-and-rulesets.md",
    }
)
GITHUB_METADATA_PREFIXES = (
    ".github/ISSUE_TEMPLATE/",
    ".github/repository-settings/",
    ".github/rulesets/",
)
OPERATOR_KEYS_PREFIXES = ("contrib/keys/operator-keys/",)
# Changes that can change what the policy path holds without a file under it:
# the directories on the path themselves (a symlink or file in their place)
# and attribute files, which change how its files are checked out or archived.
OPERATOR_KEYS_PATH_ENTRIES = frozenset({"contrib", "contrib/keys", "contrib/keys/operator-keys"})


def fold_path(path: str) -> str:
    """A path as case-insensitive checkouts compare it: NFKC-normalised and case-folded."""

    return unicodedata.normalize("NFKC", path).casefold()


FOLDED_OPERATOR_KEYS_PATH_ENTRIES = {fold_path(entry): entry for entry in OPERATOR_KEYS_PATH_ENTRIES}


def touches_operator_keys(path: str) -> bool:
    # Folded, so that case and Unicode-compatibility variants of the policy
    # path or of .gitattributes, which case-insensitive checkouts treat as
    # the same file, are routed too. ci/release/key_policy_gate.py decides
    # with its own copy (touches_policy), so that this file is not part of
    # the gate's code; test_key_policy_gate_contract.py holds the two to one
    # answer.
    folded = fold_path(path)
    entries = FOLDED_OPERATOR_KEYS_PATH_ENTRIES
    components = path.split("/")
    prefixes = ["/".join(components[:depth]) for depth in range(1, len(components) + 1)]
    return (
        any(folded.startswith(fold_path(prefix)) for prefix in OPERATOR_KEYS_PREFIXES)
        or folded in entries
        or any(fold_path(prefix) in entries and prefix != entries[fold_path(prefix)] for prefix in prefixes)
        or fold_path(PurePosixPath(path).name) == ".gitattributes"
    )


# Changes to the ML-KEM library, the v2 transport, or their build and CI wiring
# must pass the aarch64-unit, macos-arm64-unit and macos-x86_64-unit jobs of
# .github/workflows/ci-pq.yml before they merge (the pq-unit job of ci.yml).
# ci/checks/test_pq_merge_gate_contract.py fails if a CMake file, workflow or
# ci/ file that mentions ML-KEM is missing here.
PQ_UNIT_FILES = frozenset(
    {
        # The build: the WITH_MLKEM_NATIVE option, the library and its link
        # into bitcoin_node, the run-time CPU detection, the configure header,
        # and the tests, fuzz targets and benchmarks that exercise it.
        "CMakeLists.txt",
        "cmake/bitcoin-build-config.h.in",
        "cmake/mlkem-native.cmake",
        "src/CMakeLists.txt",
        "src/bench/CMakeLists.txt",
        "src/test/CMakeLists.txt",
        "src/test/fuzz/CMakeLists.txt",
        "src/util/CMakeLists.txt",
        "test/CMakeLists.txt",
        # The jobs and the gate: this classifier, the workflows that run it and
        # the PQ jobs, the scripts and evidence check of those jobs, the
        # same-tree skip that can skip them, and the tests of that wiring.
        ".github/workflows/ci-pq.yml",
        ".github/workflows/ci.yml",
        ".github/workflows/core-checks.yml",
        ".github/workflows/required-merge-gate.yml",
        "ci/checks/classify_merge_profile.py",
        "ci/checks/ctest_evidence.py",
        "ci/checks/test_ci_pq_contract.py",
        "ci/checks/test_classify_merge_profile.py",
        "ci/checks/test_mlkem_build_policy.py",
        "ci/checks/test_pq_merge_gate_contract.py",
        "ci/checks/test_tree_pass_marker.py",
        "ci/checks/tree_pass_marker.py",
        "ci/test/00_setup_env_mac_native_pq.sh",
        "ci/test/00_setup_env_native_aarch64_pq.sh",
        "ci/test/00_setup_env_s390x_unit.sh",
        "ci/test/03_test_script.sh",
        # The sources and tests.
        "src/compat/cpuid.h",
        "src/net.cpp",
        "src/net.h",
        "src/test/bip324_tests.cpp",
        "src/test/data/mlkem1024_vectors.json",
        "src/test/data/pq_transport_vectors.json",
        "src/test/mlkem_tests.cpp",
        "src/test/net_tests.cpp",
    }
)
PQ_UNIT_PREFIXES = (
    "src/bip324",
    "src/compat/cpu_features.",
    "src/crypto/mlkem",
    "src/mlkem-native/",
)
# Changes that can break hybrid post-quantum v2 transport must also pass the
# whole functional suite with it, the pq-functional job of ci-pq.yml (the
# pq-functional job of ci.yml): every change that needs the PQ unit jobs, and
# these, which those jobs neither build nor run. Only that job runs the suite
# hybrid; the other functional jobs run v1 between nodes, and the i686 job
# plain v2.
PQ_FUNCTIONAL_FILES = frozenset(
    {
        # The job's own setup: --v2pqtransport and its build.
        "ci/test/00_setup_env_native_pq_functional.sh",
        # Turns -v2transport and -v2pqtransport into the node's hybrid
        # setting, its startup warnings and line, and the connection
        # manager's options.
        "src/init.cpp",
        # The hybrid fields of getpeerinfo, getnetworkinfo and
        # getpqtransportinfo that the suite reads.
        "src/rpc/net.cpp",
        # Its checks of those fields for hybrid peers run only in the hybrid
        # suite (options.v2pqtransport).
        "test/functional/rpc_net.py",
    }
)
PQ_FUNCTIONAL_PREFIXES = (
    # The tests of v2 transport, whose nodes take hybrid transport from the run
    # mode, and whose expectations depend on it.
    "test/functional/p2p_v2_",
    # The run modes, which give each node its transport options, and the
    # Python peers (BIP324 and hybrid) that the nodes talk to.
    "test/functional/test_framework/",
)


@dataclass(frozen=True)
class Classification:
    paths: tuple[str, ...]
    invalid_paths: tuple[str, ...]
    release_policy_paths: tuple[str, ...]
    rpc_docs_paths: tuple[str, ...]
    public_docs_paths: tuple[str, ...]
    github_metadata_paths: tuple[str, ...]
    outside_paths: tuple[str, ...]

    @property
    def lightweight_profile_paths(self) -> dict[str, tuple[str, ...]]:
        return {
            RELEASE_POLICY_PROFILE: self.release_policy_paths,
            RPC_DOCS_PROFILE: self.rpc_docs_paths,
            PUBLIC_DOCS_PROFILE: self.public_docs_paths,
            GITHUB_METADATA_PROFILE: self.github_metadata_paths,
        }

    @property
    def profile(self) -> str:
        if not self.paths or self.invalid_paths or self.outside_paths:
            return SOURCE_PROFILE
        active_profiles = [
            profile
            for profile, profile_paths in self.lightweight_profile_paths.items()
            if profile_paths
        ]
        if len(active_profiles) == 1:
            return active_profiles[0]
        return SOURCE_PROFILE

    @property
    def release_policy_only(self) -> bool:
        return self.profile == RELEASE_POLICY_PROFILE

    @property
    def rpc_docs_only(self) -> bool:
        return self.profile == RPC_DOCS_PROFILE

    @property
    def public_docs_only(self) -> bool:
        return self.profile == PUBLIC_DOCS_PROFILE

    @property
    def github_metadata_only(self) -> bool:
        return self.profile == GITHUB_METADATA_PROFILE

    @property
    def pq_unit_required(self) -> bool:
        """Whether the PQ unit jobs must pass. A path that cannot be read requires them."""
        return bool(self.invalid_paths) or any(is_pq_unit_path(path) for path in self.paths)

    @property
    def pq_functional_required(self) -> bool:
        """Whether the hybrid functional suite must pass: whenever the PQ unit jobs must, and for the hybrid
        transport paths those jobs do not cover."""
        return self.pq_unit_required or any(is_pq_functional_path(path) for path in self.paths)


def normalize_path(path: str) -> str | None:
    path = path.strip()
    if not path or "\0" in path or path.startswith("/"):
        return None

    parts = PurePosixPath(path).parts
    if not parts or any(part in {"", ".", ".."} for part in parts):
        return None

    return "/".join(parts)


def is_release_policy_path(path: str) -> bool:
    return (
        path in RELEASE_TOOL_PATHS
        or path.startswith("ci/release/")
        or any(path.startswith(prefix) for prefix in OPERATOR_KEYS_PREFIXES)
        or RELEASE_TRUST_DOC_RE.fullmatch(path) is not None
    )


def is_rpc_docs_path(path: str) -> bool:
    return (
        path.startswith("doc/rpc/")
        or path.startswith("test/rpc_docs/")
        or path == "cmake/script/normalize_rpc_docs_site_paths.py"
    )


def is_public_docs_path(path: str) -> bool:
    return path not in CHECKED_DOCS_FILES and (
        path in PUBLIC_DOCS_ROOT_FILES
        or path.startswith(PUBLIC_DOCS_PREFIXES)
        or PUBLIC_RELEASE_NOTES_RE.fullmatch(path) is not None
    )


def is_github_metadata_path(path: str) -> bool:
    return path in GITHUB_METADATA_FILES or path.startswith(GITHUB_METADATA_PREFIXES)


def is_pq_unit_path(path: str) -> bool:
    return path in PQ_UNIT_FILES or path.startswith(PQ_UNIT_PREFIXES)


def is_pq_functional_path(path: str) -> bool:
    return path in PQ_FUNCTIONAL_FILES or path.startswith(PQ_FUNCTIONAL_PREFIXES)


def classify_paths(paths: list[str] | tuple[str, ...]) -> Classification:
    normalized: list[str] = []
    invalid: list[str] = []
    release_policy: list[str] = []
    rpc_docs: list[str] = []
    public_docs: list[str] = []
    github_metadata: list[str] = []
    outside: list[str] = []

    for raw_path in paths:
        path = normalize_path(raw_path)
        if path is None:
            invalid.append(raw_path)
            continue

        normalized.append(path)
        if is_release_policy_path(path):
            release_policy.append(path)
        elif is_rpc_docs_path(path):
            rpc_docs.append(path)
        elif is_public_docs_path(path):
            public_docs.append(path)
        elif is_github_metadata_path(path):
            github_metadata.append(path)
        else:
            outside.append(path)

    return Classification(
        paths=tuple(normalized),
        invalid_paths=tuple(invalid),
        release_policy_paths=tuple(release_policy),
        rpc_docs_paths=tuple(rpc_docs),
        public_docs_paths=tuple(public_docs),
        github_metadata_paths=tuple(github_metadata),
        outside_paths=tuple(outside),
    )


GIT_QUOTE_ESCAPES = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}


def unquote_git_path(name: str) -> str:
    """Undo git's C-style quoting of a path (core.quotePath), as `git diff --name-only` prints it."""

    if len(name) < 2 or not (name.startswith('"') and name.endswith('"')):
        return name
    body = name[1:-1]
    raw = bytearray()
    index = 0
    while index < len(body):
        char = body[index]
        if char != "\\":
            raw.extend(char.encode("utf8"))
            index += 1
            continue
        escape = body[index + 1 : index + 2]
        if escape in GIT_QUOTE_ESCAPES:
            raw.append(GIT_QUOTE_ESCAPES[escape])
            index += 2
        elif len(body) >= index + 4 and all(digit in "01234567" for digit in body[index + 1 : index + 4]):
            raw.append(int(body[index + 1 : index + 4], 8))
            index += 4
        else:
            raise ValueError(f"malformed quoted path: {name}")
    return raw.decode("utf8", errors="surrogateescape")


def load_changed_files(path: str) -> list[str]:
    """Paths from a NUL-separated list (`-z`), or a line-separated one with git's quoting undone."""

    with open(path, "rb") as file:
        data = file.read()
    if b"\0" in data:
        return [name.decode("utf8", errors="surrogateescape") for name in data.split(b"\0") if name]
    # git ends each name with a line feed only; a name printed unquoted
    # (core.quotePath=false) may hold U+2028 and the like, which splitlines()
    # would also split at.
    return [unquote_git_path(line) for line in data.decode("utf8", errors="surrogateescape").split("\n") if line]


def bool_output(value: bool) -> str:
    return "true" if value else "false"


def github_outputs(classification: Classification) -> dict[str, str]:
    paths = classification.paths
    return {
        "profile": classification.profile,
        "release_policy_only": bool_output(classification.release_policy_only),
        "rpc_docs_only": bool_output(classification.rpc_docs_only),
        "public_docs_only": bool_output(classification.public_docs_only),
        "github_metadata_only": bool_output(classification.github_metadata_only),
        "source_validation_required": bool_output(classification.profile == SOURCE_PROFILE),
        "changed_count": str(len(paths)),
        "touched_operator_keys": bool_output(any(touches_operator_keys(path) for path in paths)),
        "touched_release_publish": bool_output(
            any(path in RELEASE_TOOL_PATHS for path in paths)
        ),
        "touched_release_validators": bool_output(
            any(path.startswith("ci/release/") for path in paths)
        ),
        "touched_release_trust_docs": bool_output(
            any(RELEASE_TRUST_DOC_RE.fullmatch(path) for path in paths)
        ),
        "touched_rpc_docs": bool_output(bool(classification.rpc_docs_paths)),
        "touched_public_docs": bool_output(bool(classification.public_docs_paths)),
        "touched_github_metadata": bool_output(bool(classification.github_metadata_paths)),
        "pq_unit_required": bool_output(classification.pq_unit_required),
        "pq_functional_required": bool_output(classification.pq_functional_required),
    }


def write_github_output(path: str, values: dict[str, str]) -> None:
    with open(path, "a", encoding="utf8") as file:
        for key, value in values.items():
            file.write(f"{key}={value}\n")


def describe_classification(classification: Classification) -> str:
    lines = [
        f"validation_profile={classification.profile}",
        f"changed_count={len(classification.paths)}",
        f"pq_unit_required={bool_output(classification.pq_unit_required)}",
        f"pq_functional_required={bool_output(classification.pq_functional_required)}",
    ]

    if classification.release_policy_paths:
        lines.append("release_policy_paths:")
        lines.extend(f"  {path}" for path in classification.release_policy_paths)
    if classification.rpc_docs_paths:
        lines.append("rpc_docs_paths:")
        lines.extend(f"  {path}" for path in classification.rpc_docs_paths)
    if classification.public_docs_paths:
        lines.append("public_docs_paths:")
        lines.extend(f"  {path}" for path in classification.public_docs_paths)
    if classification.github_metadata_paths:
        lines.append("github_metadata_paths:")
        lines.extend(f"  {path}" for path in classification.github_metadata_paths)
    if classification.outside_paths:
        lines.append("full_validation_paths:")
        lines.extend(f"  {path}" for path in classification.outside_paths)
    if classification.invalid_paths:
        lines.append("invalid_paths:")
        lines.extend(f"  {path}" for path in classification.invalid_paths)

    return "\n".join(lines)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--changed-files",
        required=True,
        help="newline-delimited file list from git diff --name-only",
    )
    parser.add_argument(
        "--github-output",
        help="append classifier outputs to the GitHub Actions output file",
    )
    parser.add_argument(
        "--require-profile",
        choices=[
            RELEASE_POLICY_PROFILE,
            RPC_DOCS_PROFILE,
            PUBLIC_DOCS_PROFILE,
            GITHUB_METADATA_PROFILE,
            SOURCE_PROFILE,
        ],
        help="fail unless the changed files classify into this validation profile",
    )
    parser.add_argument(
        "--require-release-policy-only",
        action="store_true",
        help="fail if any changed path is outside the release-policy allowlist",
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    classification = classify_paths(load_changed_files(args.changed_files))

    print(describe_classification(classification))

    if args.github_output:
        write_github_output(args.github_output, github_outputs(classification))

    required_profile = args.require_profile
    if args.require_release_policy_only:
        required_profile = RELEASE_POLICY_PROFILE

    if required_profile is not None and classification.profile != required_profile:
        print(
            f"{required_profile} validation requires every changed path to be in "
            f"the {required_profile} allowlist",
            file=sys.stderr,
        )
        for path in classification.invalid_paths + classification.outside_paths:
            print(f"outside allowlist: {path}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
