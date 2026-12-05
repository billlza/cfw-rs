from __future__ import annotations

import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts.verify_ci_no_masking import (
    CiPolicyError,
    DEFAULT_PINS,
    DEFAULT_WORKFLOW,
    REQUIRED_RUN_SHELL,
    REQUIRED_SOURCE_ASSERTION_STEP,
    REQUIRED_SWIFT_TARGET_INFO_PROBE,
    REQUIRED_XCODE_OWNERSHIP_STEP,
    REQUIRED_XCODE_RECORD_STEP,
    audit_macos_hosted_job,
    audit_shell_test_python_isolation,
    audit_workflow,
)


PINS = "\n".join(
    [
        "RUST_VERSION=1.98.1",
        "NODE_VERSION=26.8.2",
        "PYTHON_VERSION=3.14.7",
        "XCODE_VERSION=27.0",
        "XCODE_BUILD_VERSION=27A266a",
        "MACOS_DEPLOYMENT_TARGET=15.0",
    ]
)

GOOD_WORKFLOW = """name: CI

defaults:
  run:
    shell: "/bin/bash --noprofile --norc -p -e -o pipefail {0}"

jobs:
  build:
    runs-on: xcode-27
    timeout-minutes: 60
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          ref: ${{ github.event_name == 'pull_request' && github.event.pull_request.head.sha || github.sha }}
          persist-credentials: false
""" + REQUIRED_SOURCE_ASSERTION_STEP + "\n" + """      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0
        id: validation-python
        with:
          python-version: "3.14.7"
          architecture: arm64
          update-environment: false
""" + REQUIRED_XCODE_OWNERSHIP_STEP + "\n" + REQUIRED_XCODE_RECORD_STEP + "\n" + """
      - uses: dtolnay/rust-toolchain@stable
        with:
          toolchain: "1.98.1"
      - name: Bootstrap Node
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' bootstrap-node-toolchain
      - name: Verify policy
        run: PYTHONDONTWRITEBYTECODE=1 python3 -S -B scripts/verify_policy.py
      - name: Prepare Cargo workspace inputs
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' prepare-cargo-workspace-inputs
      - name: Bootstrap policy tools
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' bootstrap-policy-tools
      - name: Assert Apple release toolchain
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' apple-toolchain
      - name: Check formatting
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' rust-fmt
      - name: Metadata
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' rust-metadata
      - name: Rust target audit
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' rust-target-audit
      - name: Cargo deny
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' cargo-deny
      - name: Swift lint
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' swift-format-lint
      - name: Swift test
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' swift-package-test
      - name: Xcode test
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' xcode-unsigned-test
      - name: Xcode analyze
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' xcode-analyze
      - name: Prepare UI
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' prepare-ui-dependencies
      - name: Test UI
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' ui-test
      - name: Build UI
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' ui-build
      - name: Audit UI
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' ui-audit
      - name: Lint
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' rust-clippy
      - name: Rust test
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' rust-test
      - name: Build boundaries
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' build-script-boundary
      - name: CI policy
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' ci-no-masking
      - name: Evidence lane
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' evidence-manifest-lane
      - name: Version contract
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' version-contract
      - name: Release tool tests
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' release-tool-tests
      - name: Bootstrap release tools
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' bootstrap-release-toolchain
      - name: Verify Xcode project
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' verify-xcode-project
      - name: Materialize libbox
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' fetch-libbox-upstream /tmp/upstream
      - name: Patch libbox
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' materialize-libbox-source /tmp/upstream /tmp/patched
      - name: Test libbox
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' libbox-source-tests /tmp/patched
      - name: Scan libbox
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' libbox-vulnerability-scan /tmp/patched
      - name: Build libbox
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' build-libbox /tmp/patched
      - name: Install Tauri
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' install-tauri-cli
        env:
          TMPDIR: ${{ runner.temp }}
      - name: Signer integration
        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' updater-signer-integration
"""

EXACT_SOURCE_EXPRESSION = (
    "${{ github.event_name == 'pull_request' && "
    "github.event.pull_request.head.sha || github.sha }}"
)
CHECKOUT_STEP = (
    "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
    "        with:\n"
    f"          ref: {EXACT_SOURCE_EXPRESSION}\n"
    "          persist-credentials: false\n"
)
SOURCE_ASSERTION_STEP = REQUIRED_SOURCE_ASSERTION_STEP + "\n"
XCODE_OWNERSHIP_STEP = REQUIRED_XCODE_OWNERSHIP_STEP + "\n"


class VerifyCiNoMaskingTests(unittest.TestCase):
    def _write(self, directory: Path, workflow: str, pins: str = PINS) -> tuple[Path, Path]:
        workflow_path = directory / "ci.yml"
        pins_path = directory / "pins.env"
        workflow_path.write_text(workflow, encoding="utf-8")
        pins_path.write_text(pins, encoding="utf-8")
        return workflow_path, pins_path

    def test_repository_workflow_passes(self) -> None:
        # The real, checked-in workflow must satisfy the policy.
        audit_workflow(DEFAULT_WORKFLOW, DEFAULT_PINS)

    def test_native_preflight_uses_the_policy_tools_selected_by_the_release_environment(self) -> None:
        workflow = DEFAULT_WORKFLOW.read_text(encoding="utf-8")
        step = workflow.split("      - name: Assert selected Apple validation toolchain\n", 1)[1]
        step = step.split("\n      - name:", 1)[0]
        # The preceding assertion validated this interpreter. Run the remaining
        # workflow commands with a fresh home and independently selected tools.
        assertions = step.split(' = "Python $PYTHON_VERSION"\n', 1)[1]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            scripts = root / "scripts"
            scripts.mkdir()
            (scripts / "release_tool_environment.sh").write_text(
                'cfw_seal_release_tool_environment() {\n'
                '  test "$1" = unsigned-validation\n'
                '  test "$CFW_UNSIGNED_VALIDATION_PYTHON" = "$validation_python"\n'
                '  export CFW_RELEASE_CARGO_AUDIT_EXECUTABLE="$PWD/selected-audit"\n'
                '  export CFW_RELEASE_CARGO_DENY_EXECUTABLE="$PWD/selected-deny"\n'
                '}\n', encoding="utf-8",
            )
            for name in ("audit", "deny"):
                tool = root / f"selected-{name}"
                tool.write_text(
                    f'#!/bin/sh\ntest "$1" = --version || exit 2\necho "cargo-{name} 1.2.3"\n',
                    encoding="utf-8",
                )
                tool.chmod(0o700)
            cases = (
                ("1.2.3", "1.2.3", True),
                ("0.0.1", "1.2.3", False),
                ("1.2.3", "0.0.1", False),
            )
            for audit, deny, should_pass in cases:
                with self.subTest(audit=audit, deny=deny):
                    result = subprocess.run(
                        ["/bin/bash", "-peuc", assertions],
                        cwd=root,
                        capture_output=True,
                        env={
                            "HOME": temporary,
                            "PATH": "/usr/bin:/bin",
                            "validation_python": "/fixture/python",
                            "CARGO_AUDIT_VERSION": audit,
                            "CARGO_DENY_VERSION": deny,
                        },
                    )
                    self.assertEqual(result.returncode == 0, should_pass, result.stderr)

    def test_standalone_gate_requires_an_early_unconditional_public_umask(self) -> None:
        source_gate = Path(__file__).resolve().parents[1] / "run_release_ci_gate.sh"
        source = source_gate.read_text(encoding="utf-8")
        self.assertEqual(source.count("\numask 022\n"), 1)
        variants = (
            ("removed", ""),
            ("commented", "# umask 022\n"),
            ("private-default", "umask 077\n"),
            ("unreachable", "if false; then\n  umask 022\nfi\n"),
        )
        for name, replacement in variants:
            with self.subTest(variant=name), tempfile.TemporaryDirectory() as temporary:
                drifted_gate = Path(temporary) / "run_release_ci_gate.sh"
                drifted_gate.write_text(
                    source.replace("umask 022\n", replacement, 1),
                    encoding="utf-8",
                )
                with patch(
                    "scripts.verify_ci_no_masking.RELEASE_CI_GATE", drifted_gate
                ), self.assertRaisesRegex(
                    CiPolicyError, "must set umask 022 before loading helpers or dispatching"
                ):
                    audit_workflow(DEFAULT_WORKFLOW, DEFAULT_PINS)

    def test_rust_test_gate_cannot_drop_all_features(self) -> None:
        source_gate = Path(__file__).resolve().parents[1] / "native_ui_development_checks.sh"
        source = source_gate.read_text(encoding="utf-8")
        required = (
            '"$CFW_RELEASE_CARGO_EXECUTABLE" test '
            "\\"
            "\n"
            "      --locked --workspace --all-targets --all-features"
        )
        self.assertIn(required, source)
        with tempfile.TemporaryDirectory() as temporary:
            drifted_gate = Path(temporary) / "native_ui_development_checks.sh"
            drifted_gate.write_text(
                source.replace(
                    required,
                    required.removesuffix(" --all-features"),
                    1,
                ),
                encoding="utf-8",
            )
            with patch(
                "scripts.verify_ci_no_masking.NATIVE_UI_DEVELOPMENT_CHECKS", drifted_gate
            ), self.assertRaisesRegex(
                CiPolicyError, "omits required Cargo command"
            ):
                audit_workflow(DEFAULT_WORKFLOW, DEFAULT_PINS)

    def test_swift_test_gate_cannot_drop_no_parallel(self) -> None:
        source_gate = Path(__file__).resolve().parents[1] / "run_release_ci_gate.sh"
        source = source_gate.read_text(encoding="utf-8")
        required = "      --no-parallel \\\n"
        self.assertIn(required, source)
        with tempfile.TemporaryDirectory() as temporary:
            drifted_gate = Path(temporary) / "run_release_ci_gate.sh"
            drifted_gate.write_text(
                source.replace(required, "", 1),
                encoding="utf-8",
            )
            with patch(
                "scripts.verify_ci_no_masking.RELEASE_CI_GATE", drifted_gate
            ), self.assertRaisesRegex(
                CiPolicyError, "deterministic Swift package test command"
            ):
                audit_workflow(DEFAULT_WORKFLOW, DEFAULT_PINS)

    def test_tauri_install_requires_runner_owned_temporary_directory(self) -> None:
        required = "        env:\n          TMPDIR: ${{ runner.temp }}\n"
        self.assertIn(required, GOOD_WORKFLOW)
        with tempfile.TemporaryDirectory() as temporary:
            workflow_path, pins_path = self._write(
                Path(temporary),
                GOOD_WORKFLOW.replace(required, "", 1),
            )
            with self.assertRaisesRegex(
                CiPolicyError,
                "runner-owned temporary directory",
            ):
                audit_workflow(workflow_path, pins_path)

    def test_tauri_gate_cannot_drop_explicit_temporary_forwarding(self) -> None:
        source_gate = Path(__file__).resolve().parents[1] / "run_release_ci_gate.sh"
        source = source_gate.read_text(encoding="utf-8")
        required = (
            '    TMPDIR="$tauri_temporary_parent" \\\n'
            '      /bin/bash -p "$repo_root/scripts/install_pinned_tauri_cli.sh"\n'
        )
        self.assertIn(required, source)
        with tempfile.TemporaryDirectory() as temporary:
            drifted_gate = Path(temporary) / "run_release_ci_gate.sh"
            drifted_gate.write_text(
                source.replace(
                    required,
                    '    /bin/bash -p "$repo_root/scripts/install_pinned_tauri_cli.sh"\n',
                    1,
                ),
                encoding="utf-8",
            )
            with patch(
                "scripts.verify_ci_no_masking.RELEASE_CI_GATE",
                drifted_gate,
            ), self.assertRaisesRegex(
                CiPolicyError,
                "temporary-directory forwarding",
            ):
                audit_workflow(DEFAULT_WORKFLOW, DEFAULT_PINS)

    def test_tauri_gate_cannot_drop_colon_path_rejection(self) -> None:
        source_gate = Path(__file__).resolve().parents[1] / "run_release_ci_gate.sh"
        source = source_gate.read_text(encoding="utf-8")
        required = "must not contain ':'"
        self.assertIn(required, source)
        with tempfile.TemporaryDirectory() as temporary:
            drifted_gate = Path(temporary) / "run_release_ci_gate.sh"
            drifted_gate.write_text(
                source.replace(required, "unreviewed path policy", 1),
                encoding="utf-8",
            )
            with patch(
                "scripts.verify_ci_no_masking.RELEASE_CI_GATE",
                drifted_gate,
            ), self.assertRaisesRegex(
                CiPolicyError,
                "omits required implementation",
            ):
                audit_workflow(DEFAULT_WORKFLOW, DEFAULT_PINS)

    def test_gate_commands_cannot_be_made_unreachable(self) -> None:
        source_gate = Path(__file__).resolve().parents[1] / "run_release_ci_gate.sh"
        source = source_gate.read_text(encoding="utf-8")
        active = (
            "    cfw_run_with_release_cargo_runtime \\\n"
            '      "$repo_root" cfw_run_release_python_script \\\n'
            '      "$repo_root" "$repo_root/scripts/audit_cargo_policy.py"'
        )
        unreachable = (
            "    if false; then\n"
            + "\n".join(f"  {line}" for line in active.splitlines())
            + "\n    fi"
        )
        self.assertIn(active, source)
        with tempfile.TemporaryDirectory() as temporary:
            drifted_gate = Path(temporary) / "run_release_ci_gate.sh"
            drifted_gate.write_text(
                source.replace(active, unreachable, 1),
                encoding="utf-8",
            )
            with patch(
                "scripts.verify_ci_no_masking.RELEASE_CI_GATE",
                drifted_gate,
            ), self.assertRaisesRegex(CiPolicyError, "exact reviewed dispatch policy"):
                audit_workflow(DEFAULT_WORKFLOW, DEFAULT_PINS)

    def test_workflow_cannot_replace_the_gate_after_self_audit(self) -> None:
        source = DEFAULT_WORKFLOW.read_text(encoding="utf-8")
        anchor = (
            "      - name: Verify evidence manifest lane (positive and negative)\n"
            "        run: ./scripts/run_release_ci_gate.sh "
        )
        injected = (
            "      - name: Replace reviewed gate\n"
            "        run: cp scripts/run_release_ci_gate.sh /tmp/release-gate.bak; "
            "cp /usr/bin/true scripts/run_release_ci_gate.sh\n"
            "      - name: Restore reviewed gate\n"
            "        run: cp /tmp/release-gate.bak scripts/run_release_ci_gate.sh\n"
            + anchor
        )
        self.assertIn(anchor, source)
        with tempfile.TemporaryDirectory() as temporary:
            workflow = Path(temporary) / "ci.yml"
            workflow.write_text(source.replace(anchor, injected, 1), encoding="utf-8")
            with patch(
                "scripts.verify_ci_no_masking.DEFAULT_WORKFLOW",
                workflow,
            ), self.assertRaisesRegex(CiPolicyError, "exact reviewed execution policy"):
                audit_workflow(workflow, DEFAULT_PINS)

    def test_fetch_gate_does_not_read_account_git_state(self) -> None:
        wrapper = (
            Path(__file__).resolve().parents[1] / "run_release_ci_gate.sh"
        ).read_text(encoding="utf-8")
        for fragment in (
            '"HOME=/var/empty"',
            '"GIT_ATTR_NOSYSTEM=1"',
            '"GIT_CONFIG_GLOBAL=/dev/null"',
            '"GIT_CONFIG_NOSYSTEM=1"',
            '"GIT_TERMINAL_PROMPT=0"',
            "-c core.attributesFile=/dev/null",
        ):
            self.assertIn(fragment, wrapper)
        self.assertNotIn('"HOME=$HOME"', wrapper)

    def test_good_synthetic_workflow_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workflow_path, pins_path = self._write(Path(tmp), GOOD_WORKFLOW)
            audit_workflow(workflow_path, pins_path)

    def test_tauri_rust_gates_require_the_built_frontend_in_the_same_job(self) -> None:
        ui_build = (
            "      - name: Build UI\n"
            "        run: ./scripts/run_release_ci_gate.sh "
            "--validation-python-executable "
            "'${{ steps.validation-python.outputs.python-path }}' ui-build\n"
        )
        rust_clippy = (
            "      - name: Lint\n"
            "        run: ./scripts/run_release_ci_gate.sh "
            "--validation-python-executable "
            "'${{ steps.validation-python.outputs.python-path }}' rust-clippy\n"
        )
        rust_test = (
            "      - name: Rust test\n"
            "        run: ./scripts/run_release_ci_gate.sh "
            "--validation-python-executable "
            "'${{ steps.validation-python.outputs.python-path }}' rust-test\n"
        )
        variants = (
            GOOD_WORKFLOW.replace(ui_build, "", 1),
            GOOD_WORKFLOW.replace(ui_build, "", 1).replace(
                rust_clippy, rust_clippy + ui_build, 1
            ),
            GOOD_WORKFLOW.replace(ui_build, "", 1).replace(
                rust_test, rust_test + ui_build, 1
            ),
        )
        for workflow in variants:
            with self.subTest(workflow=workflow), tempfile.TemporaryDirectory() as tmp:
                workflow_path, pins_path = self._write(Path(tmp), workflow)
                with self.assertRaisesRegex(CiPolicyError, "ui-build"):
                    audit_workflow(workflow_path, pins_path)

    def test_ui_build_requires_node_and_prepared_dependencies_first(self) -> None:
        ui_build = (
            "      - name: Build UI\n"
            "        run: ./scripts/run_release_ci_gate.sh "
            "--validation-python-executable "
            "'${{ steps.validation-python.outputs.python-path }}' ui-build\n"
        )
        producers = (
            (
                "      - name: Bootstrap Node\n"
                "        run: ./scripts/run_release_ci_gate.sh "
                "--validation-python-executable "
                "'${{ steps.validation-python.outputs.python-path }}' "
                "bootstrap-node-toolchain\n"
            ),
            (
                "      - name: Prepare UI\n"
                "        run: ./scripts/run_release_ci_gate.sh "
                "--validation-python-executable "
                "'${{ steps.validation-python.outputs.python-path }}' "
                "prepare-ui-dependencies\n"
            ),
        )
        for producer in producers:
            workflow = GOOD_WORKFLOW.replace(producer, "", 1).replace(
                ui_build, ui_build + producer, 1
            )
            with self.subTest(producer=producer), tempfile.TemporaryDirectory() as tmp:
                workflow_path, pins_path = self._write(Path(tmp), workflow)
                with self.assertRaisesRegex(
                    CiPolicyError, "bootstrap Node and prepare UI dependencies"
                ):
                    audit_workflow(workflow_path, pins_path)

    def test_checkout_is_required_exactly_once_per_job(self) -> None:
        variants = (
            GOOD_WORKFLOW.replace(CHECKOUT_STEP, "", 1),
            GOOD_WORKFLOW.replace(CHECKOUT_STEP, CHECKOUT_STEP * 2, 1),
        )
        for workflow in variants:
            with self.subTest(workflow=workflow), tempfile.TemporaryDirectory() as tmp:
                workflow_path, pins_path = self._write(Path(tmp), workflow)
                with self.assertRaisesRegex(CiPolicyError, "exactly one actions/checkout"):
                    audit_workflow(workflow_path, pins_path)

    def test_checkout_action_must_remain_commit_pinned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_checkout = CHECKOUT_STEP.replace(
                "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                "actions/checkout@v6",
            )
            workflow_path, pins_path = self._write(
                Path(tmp), GOOD_WORKFLOW.replace(CHECKOUT_STEP, bad_checkout, 1)
            )
            with self.assertRaisesRegex(CiPolicyError, "must start with pinned"):
                audit_workflow(workflow_path, pins_path)

    def test_checkout_ref_must_bind_pull_request_head_or_event_sha(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_checkout = CHECKOUT_STEP.replace(
                EXACT_SOURCE_EXPRESSION,
                "${{ github.sha }}",
            )
            workflow_path, pins_path = self._write(
                Path(tmp), GOOD_WORKFLOW.replace(CHECKOUT_STEP, bad_checkout, 1)
            )
            with self.assertRaisesRegex(
                CiPolicyError, "exact pull-request-head-or-event SHA ref"
            ):
                audit_workflow(workflow_path, pins_path)

    def test_checkout_cannot_persist_or_accept_explicit_credentials(self) -> None:
        variants = (
            CHECKOUT_STEP.replace("          persist-credentials: false\n", ""),
            CHECKOUT_STEP.replace("persist-credentials: false", "persist-credentials: true"),
            CHECKOUT_STEP.replace(
                "          persist-credentials: false\n",
                "          persist-credentials: false\n"
                "          token: ${{ secrets.RELEASE_TOKEN }}\n",
            ),
        )
        for checkout in variants:
            with self.subTest(checkout=checkout), tempfile.TemporaryDirectory() as tmp:
                workflow_path, pins_path = self._write(
                    Path(tmp), GOOD_WORKFLOW.replace(CHECKOUT_STEP, checkout, 1)
                )
                with self.assertRaisesRegex(CiPolicyError, "persist-credentials: false"):
                    audit_workflow(workflow_path, pins_path)

    def test_exact_head_assertion_must_immediately_follow_checkout(self) -> None:
        intervening_step = (
            "      - name: Intervening step\n"
            "        run: /usr/bin/true\n"
        )
        variants = (
            GOOD_WORKFLOW.replace(SOURCE_ASSERTION_STEP, "", 1),
            GOOD_WORKFLOW.replace(
                SOURCE_ASSERTION_STEP,
                intervening_step + SOURCE_ASSERTION_STEP,
                1,
            ),
        )
        for workflow in variants:
            with self.subTest(workflow=workflow), tempfile.TemporaryDirectory() as tmp:
                workflow_path, pins_path = self._write(Path(tmp), workflow)
                with self.assertRaisesRegex(CiPolicyError, "immediately assert"):
                    audit_workflow(workflow_path, pins_path)

    def test_exact_head_assertion_requires_absolute_system_git(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_assertion = SOURCE_ASSERTION_STEP.replace("/usr/bin/git", "git")
            workflow_path, pins_path = self._write(
                Path(tmp),
                GOOD_WORKFLOW.replace(SOURCE_ASSERTION_STEP, bad_assertion, 1),
            )
            with self.assertRaisesRegex(
                CiPolicyError, "absolute /bin/test and /usr/bin/git"
            ):
                audit_workflow(workflow_path, pins_path)

    def test_exact_head_assertion_requires_macos_system_test(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_assertion = SOURCE_ASSERTION_STEP.replace(
                "/bin/test", "/usr/bin/test"
            )
            workflow_path, pins_path = self._write(
                Path(tmp),
                GOOD_WORKFLOW.replace(SOURCE_ASSERTION_STEP, bad_assertion, 1),
            )
            with self.assertRaisesRegex(CiPolicyError, "absolute /bin/test"):
                audit_workflow(workflow_path, pins_path)

    def test_latest_xcode_selection_and_identity_are_required_in_order(self) -> None:
        variants = (
            GOOD_WORKFLOW.replace(XCODE_OWNERSHIP_STEP, "", 1),
            GOOD_WORKFLOW.replace(XCODE_OWNERSHIP_STEP, XCODE_OWNERSHIP_STEP * 2, 1),
            GOOD_WORKFLOW.replace(REQUIRED_XCODE_RECORD_STEP, "", 1),
            GOOD_WORKFLOW.replace("scripts/select_ci_xcode.py", "scripts/unreviewed_selector.py", 1),
            GOOD_WORKFLOW.replace("--github-env", "--inspect --github-env", 1),
        )
        for workflow in variants:
            with self.subTest(workflow=workflow), tempfile.TemporaryDirectory() as tmp:
                workflow_path, pins_path = self._write(Path(tmp), workflow)
                with self.assertRaises(CiPolicyError):
                    audit_workflow(workflow_path, pins_path)

    def test_latest_xcode_selection_follows_pinned_python_setup(self) -> None:
        rust_setup = "      - uses: dtolnay/rust-toolchain@stable\n"
        self.assertIn(rust_setup, GOOD_WORKFLOW)
        moved = GOOD_WORKFLOW.replace(XCODE_OWNERSHIP_STEP, "", 1).replace(
            rust_setup, XCODE_OWNERSHIP_STEP + rust_setup, 1
        )
        with tempfile.TemporaryDirectory() as tmp:
            workflow_path, pins_path = self._write(Path(tmp), moved)
            with self.assertRaisesRegex(CiPolicyError, "Xcode ownership"):
                audit_workflow(workflow_path, pins_path)

    def test_workflow_cannot_pin_a_stale_xcode_installation(self) -> None:
        for injected in (
            "env:\n  DEVELOPER_DIR: /Applications/Xcode_27.0.app/Contents/Developer\n",
            "env:\n  STALE_XCODE_IDENTITY: Build version 27A266a\n",
        ):
            with self.subTest(injected=injected), tempfile.TemporaryDirectory() as tmp:
                workflow_path, pins_path = self._write(Path(tmp), injected + GOOD_WORKFLOW)
                with self.assertRaisesRegex(CiPolicyError, "hard-coded release identity"):
                    audit_workflow(workflow_path, pins_path)

    def test_privileged_xcode_commands_are_confined_to_normalization(self) -> None:
        injected = (
            "      - name: Unreviewed privileged step\n"
            "        run: /usr/bin/sudo -n /usr/bin/true\n"
        )
        workflow = GOOD_WORKFLOW.replace(
            XCODE_OWNERSHIP_STEP,
            XCODE_OWNERSHIP_STEP + injected,
            1,
        )
        with tempfile.TemporaryDirectory() as tmp:
            workflow_path, pins_path = self._write(Path(tmp), workflow)
            with self.assertRaisesRegex(CiPolicyError, "privileged Xcode ownership"):
                audit_workflow(workflow_path, pins_path)

    def test_runtime_assertion_must_use_the_checkout_event_sha(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_assertion = SOURCE_ASSERTION_STEP.replace(
                EXACT_SOURCE_EXPRESSION,
                "${{ github.sha }}",
            )
            workflow_path, pins_path = self._write(
                Path(tmp),
                GOOD_WORKFLOW.replace(SOURCE_ASSERTION_STEP, bad_assertion, 1),
            )
            with self.assertRaisesRegex(CiPolicyError, "exact event SHA"):
                audit_workflow(workflow_path, pins_path)

    def test_runtime_assertion_must_use_workflow_file_sha(self) -> None:
        replacements = (
            "${{ github.sha }}",
            "${{ github.workflow_ref }}",
            "a" * 40,
        )
        for replacement in replacements:
            with self.subTest(replacement=replacement), tempfile.TemporaryDirectory() as tmp:
                bad_assertion = SOURCE_ASSERTION_STEP.replace(
                    "${{ github.workflow_sha }}",
                    replacement,
                )
                workflow_path, pins_path = self._write(
                    Path(tmp),
                    GOOD_WORKFLOW.replace(
                        SOURCE_ASSERTION_STEP,
                        bad_assertion,
                        1,
                    ),
                )
                with self.assertRaisesRegex(CiPolicyError, "workflow-file"):
                    audit_workflow(workflow_path, pins_path)

    def test_fixed_privileged_shell_boundary_is_required(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = GOOD_WORKFLOW.replace(
                "defaults:\n"
                "  run:\n"
                f'    shell: "{REQUIRED_RUN_SHELL}"\n\n',
                "",
            )
            workflow_path, pins_path = self._write(Path(tmp), missing)
            with self.assertRaisesRegex(CiPolicyError, "privileged Bash boundary"):
                audit_workflow(workflow_path, pins_path)

        with tempfile.TemporaryDirectory() as tmp:
            drifted = GOOD_WORKFLOW.replace(REQUIRED_RUN_SHELL, "bash {0}")
            workflow_path, pins_path = self._write(Path(tmp), drifted)
            with self.assertRaisesRegex(CiPolicyError, "shell override|privileged Bash"):
                audit_workflow(workflow_path, pins_path)

    def test_privileged_shell_ignores_bash_env_before_a_failing_step(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            startup = root / "startup.sh"
            step = root / "step.sh"
            startup.write_text("exit 0\n", encoding="utf-8")
            step.write_text("false\n", encoding="utf-8")
            environment = dict(os.environ)
            environment["BASH_ENV"] = str(startup)

            ordinary = subprocess.run(
                [
                    "/bin/bash",
                    "--noprofile",
                    "--norc",
                    "-e",
                    "-o",
                    "pipefail",
                    str(step),
                ],
                check=False,
                capture_output=True,
                env=environment,
                text=True,
            )
            self.assertEqual(ordinary.returncode, 0)

            privileged = subprocess.run(
                shlex.split(REQUIRED_RUN_SHELL.replace("{0}", str(step))),
                check=False,
                capture_output=True,
                env=environment,
                text=True,
            )
            self.assertNotEqual(privileged.returncode, 0)

    def test_privileged_shell_ignores_exported_function_replacement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            step = Path(tmp) / "step.sh"
            step.write_text("false\n", encoding="utf-8")
            environment = dict(os.environ)
            environment.pop("BASH_ENV", None)
            environment["BASH_FUNC_false%%"] = "() { return 0; }"

            ordinary = subprocess.run(
                [
                    "/bin/bash",
                    "--noprofile",
                    "--norc",
                    "-e",
                    "-o",
                    "pipefail",
                    str(step),
                ],
                check=False,
                capture_output=True,
                env=environment,
                text=True,
            )
            self.assertEqual(ordinary.returncode, 0)

            privileged = subprocess.run(
                shlex.split(REQUIRED_RUN_SHELL.replace("{0}", str(step))),
                check=False,
                capture_output=True,
                env=environment,
                text=True,
            )
            self.assertNotEqual(privileged.returncode, 0)

    def test_bash_env_is_rejected_at_every_workflow_scope(self) -> None:
        variants = (
            GOOD_WORKFLOW.replace(
                "env:\n",
                "env:\n  BASH_ENV: .github/ci-bootstrap.sh\n",
                1,
            ),
            GOOD_WORKFLOW.replace(
                "    timeout-minutes: 60\n",
                "    timeout-minutes: 60\n"
                "    env:\n"
                "      BASH_ENV: .github/ci-bootstrap.sh\n",
                1,
            ),
            GOOD_WORKFLOW.replace(
                "      - name: Verify Xcode project\n",
                "      - name: Verify Xcode project\n"
                "        env:\n"
                "          BASH_ENV: .github/ci-bootstrap.sh\n",
            ),
        )
        for workflow in variants:
            with self.subTest(workflow=workflow), tempfile.TemporaryDirectory() as tmp:
                workflow_path, pins_path = self._write(Path(tmp), workflow)
                with self.assertRaisesRegex(CiPolicyError, "BASH_ENV"):
                    audit_workflow(workflow_path, pins_path)

    def test_github_env_cannot_inject_bash_env_for_later_steps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "      - name: Verify Xcode project",
                "      - name: Inject startup hook\n"
                "        run: echo 'BASH_ENV=.github/ci-bootstrap.sh' >>\"$GITHUB_ENV\"\n"
                "      - name: Verify Xcode project",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "BASH_ENV"):
                audit_workflow(workflow_path, pins_path)

    def test_or_true_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' rust-fmt",
                "run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' rust-fmt || true",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, r"\|\| true"):
                audit_workflow(workflow_path, pins_path)

    def test_continue_on_error_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "      - name: Lint",
                "      - name: Lint\n        continue-on-error: true",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "continue-on-error"):
                audit_workflow(workflow_path, pins_path)

    def test_continue_on_error_false_is_still_rejected_as_mutable_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "      - name: Lint",
                "      - name: Lint\n        continue-on-error: false",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "continue-on-error"):
                audit_workflow(workflow_path, pins_path)

    def test_step_shell_override_cannot_mask_a_release_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "      - name: Verify Xcode project\n",
                "      - name: Verify Xcode project\n"
                "        shell: bash --noprofile --norc -c 'source {0}; exit 0'\n",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "shell"):
                audit_workflow(workflow_path, pins_path)

    def test_job_default_shell_override_cannot_mask_release_gates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "    timeout-minutes: 60\n",
                "    timeout-minutes: 60\n"
                "    defaults:\n"
                "      run:\n"
                "        shell: bash --noprofile --norc -c 'source {0}; exit 0'\n",
                1,
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "shell"):
                audit_workflow(workflow_path, pins_path)

    def test_step_working_directory_cannot_substitute_a_release_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "      - name: Verify Xcode project\n",
                "      - name: Verify Xcode project\n"
                "        working-directory: /tmp/substitute\n",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "working-directory"):
                audit_workflow(workflow_path, pins_path)

    def test_job_default_working_directory_cannot_substitute_release_gates(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "    timeout-minutes: 60\n",
                "    timeout-minutes: 60\n"
                "    defaults:\n"
                "      run:\n"
                "        working-directory: /tmp/substitute\n",
                1,
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "working-directory"):
                audit_workflow(workflow_path, pins_path)

    def test_unconditional_skip_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "      - name: Lint",
                "      - name: Lint\n        if: false",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "conditionally skip"):
                audit_workflow(workflow_path, pins_path)

    def test_expression_condition_on_required_step_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "      - name: Verify Xcode project",
                "      - name: Verify Xcode project\n"
                "        if: github.event_name == 'schedule'",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "conditionally skip"):
                audit_workflow(workflow_path, pins_path)

    def test_sequence_first_condition_key_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "      - name: Verify Xcode project",
                "      - if: false\n        name: Verify Xcode project",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "conditionally skip"):
                audit_workflow(workflow_path, pins_path)

    def test_sequence_first_continue_on_error_key_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "      - name: Verify Xcode project",
                "      - continue-on-error: true\n"
                "        name: Verify Xcode project",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "mask"):
                audit_workflow(workflow_path, pins_path)

    def test_condition_after_compact_sequence_block_scalar_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            old = (
                "      - name: Verify Xcode project\n"
                "        run: ./scripts/run_release_ci_gate.sh "
                "--validation-python-executable "
                "'${{ steps.validation-python.outputs.python-path }}' verify-xcode-project"
            )
            new = (
                "      - run: |\n"
                "          ./scripts/run_release_ci_gate.sh "
                "--validation-python-executable "
                "'${{ steps.validation-python.outputs.python-path }}' verify-xcode-project\n"
                "        if: false\n"
                "        name: Verify Xcode project"
            )
            workflow_path, pins_path = self._write(Path(tmp), GOOD_WORKFLOW.replace(old, new))
            with self.assertRaisesRegex(CiPolicyError, "conditionally skip"):
                audit_workflow(workflow_path, pins_path)

    def test_quoted_condition_key_is_outside_the_release_yaml_dialect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "      - name: Verify Xcode project",
                "      - name: Verify Xcode project\n        \"if\": false",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "quoted YAML mapping keys"):
                audit_workflow(workflow_path, pins_path)

    def test_flow_mapping_condition_is_outside_the_release_yaml_dialect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            old = (
                "      - name: Verify Xcode project\n"
                "        run: ./scripts/run_release_ci_gate.sh "
                "--validation-python-executable "
                "'${{ steps.validation-python.outputs.python-path }}' verify-xcode-project"
            )
            new = (
                "      - {name: Verify Xcode project, if: false, run: "
                "./scripts/run_release_ci_gate.sh --validation-python-executable "
                "'${{ steps.validation-python.outputs.python-path }}' verify-xcode-project}"
            )
            workflow_path, pins_path = self._write(Path(tmp), GOOD_WORKFLOW.replace(old, new))
            with self.assertRaisesRegex(CiPolicyError, "flow-style YAML mappings"):
                audit_workflow(workflow_path, pins_path)

    def test_anchor_merge_condition_is_outside_the_release_yaml_dialect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "      - name: Verify Xcode project",
                "      - &conditional\n"
                "        \"if\": false\n"
                "        name: Conditional template\n"
                "        run: echo template\n"
                "      - <<: *conditional\n"
                "        name: Verify Xcode project",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "anchors, aliases, and merges"):
                audit_workflow(workflow_path, pins_path)

    def test_multiline_explicit_condition_key_is_outside_release_dialect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            old = (
                "      - name: Verify Xcode project\n"
                "        run: ./scripts/run_release_ci_gate.sh "
                "--validation-python-executable "
                "'${{ steps.validation-python.outputs.python-path }}' verify-xcode-project"
            )
            new = (
                "      - ?\n"
                "          if\n"
                "        : false\n"
                "        name: Verify Xcode project\n"
                "        run: ./scripts/run_release_ci_gate.sh "
                "--validation-python-executable "
                "'${{ steps.validation-python.outputs.python-path }}' verify-xcode-project"
            )
            workflow_path, pins_path = self._write(Path(tmp), GOOD_WORKFLOW.replace(old, new))
            with self.assertRaisesRegex(CiPolicyError, "explicit YAML mapping"):
                audit_workflow(workflow_path, pins_path)

    def test_explicit_mapping_value_is_outside_release_dialect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "      - name: Verify Xcode project",
                "      - : false\n        name: Verify Xcode project",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "explicit YAML mapping values"):
                audit_workflow(workflow_path, pins_path)

    def test_expression_condition_on_release_job_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "    runs-on: xcode-27",
                "    if: ${{ github.ref_protected }}\n    runs-on: xcode-27",
                1,
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "conditionally skip"):
                audit_workflow(workflow_path, pins_path)

    def test_set_plus_e_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' rust-clippy",
                "run: |\n          set +e\n          ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' rust-clippy",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, r"set \+e"):
                audit_workflow(workflow_path, pins_path)

    def test_missing_timeout_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace("    timeout-minutes: 60\n", "")
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "timeout-minutes"):
                audit_workflow(workflow_path, pins_path)

    def test_drifted_rust_toolchain_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace('toolchain: "1.98.1"', 'toolchain: "1.98.0"')
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "Rust toolchain"):
                audit_workflow(workflow_path, pins_path)

    def test_multiple_node_toolchains_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "      - name: Bootstrap Node",
                "      - name: Second node\n"
                "        run: use node-20.0.0/bin/npm\n"
                "      - name: Bootstrap Node",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "multiple Node.js toolchains"):
                audit_workflow(workflow_path, pins_path)

    def test_dropped_clippy_gate_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "' rust-clippy",
                "' rust-test",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "-D warnings"):
                audit_workflow(workflow_path, pins_path)

    def test_commented_out_required_gate_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' rust-clippy",
                "        # run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' rust-clippy",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "-D warnings"):
                audit_workflow(workflow_path, pins_path)

    def test_gate_name_outside_run_command_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "      - name: Lint\n"
                "        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' rust-clippy",
                "      - name: rust-clippy\n        run: /bin/false",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "-D warnings"):
                audit_workflow(workflow_path, pins_path)

    def test_early_success_before_gate_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' rust-clippy",
                "run: exit 0; ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' rust-clippy",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "-D warnings"):
                audit_workflow(workflow_path, pins_path)

    def test_unreachable_conditional_gate_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' rust-clippy",
                "run: |\n"
                "          if false; then\n"
                "            ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' rust-clippy\n"
                "          fi",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "-D warnings"):
                audit_workflow(workflow_path, pins_path)

    def test_redirected_gate_command_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' rust-clippy",
                "run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' rust-clippy >/dev/null",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "-D warnings"):
                audit_workflow(workflow_path, pins_path)

    def test_commented_out_gate_implementation_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            workflow_path, pins_path = self._write(directory, GOOD_WORKFLOW)
            real_gate = Path(__file__).resolve().parents[1] / "run_release_ci_gate.sh"
            gate_source = real_gate.read_text(encoding="utf-8")
            active_line = "  cfw_run_warning_free_policy_install \\\n"
            self.assertIn(active_line, gate_source)
            gate_path = directory / "run_release_ci_gate.sh"
            gate_path.write_text(
                gate_source.replace(
                    active_line,
                    "  # cfw_run_warning_free_policy_install \\\n",
                ),
                encoding="utf-8",
            )
            with patch(
                "scripts.verify_ci_no_masking.RELEASE_CI_GATE",
                gate_path,
            ):
                with self.assertRaisesRegex(
                    CiPolicyError,
                    "cfw_run_warning_free_policy_install",
                ):
                    audit_workflow(workflow_path, pins_path)

    def test_dropped_swift_warnings_as_errors_gate_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' swift-package-test",
                "run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' swift-format-lint",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "warnings-as-errors"):
                audit_workflow(workflow_path, pins_path)

    def test_ambient_swift_driver_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' swift-format-lint",
                "run: /usr/bin/swift format lint --recursive --strict native/macos/Sources",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "closed Apple driver"):
                audit_workflow(workflow_path, pins_path)

    def test_swift_host_probe_cannot_restore_noisy_version_identity(self) -> None:
        source = DEFAULT_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(REQUIRED_SWIFT_TARGET_INFO_PROBE, source)
        noisy = (
            'swift_target_info="$(/usr/bin/swift --version | /usr/bin/sed -n \'1p\')"\n'
            '          test "$swift_target_info" != ""'
        )
        with tempfile.TemporaryDirectory() as tmp:
            workflow_path, pins_path = self._write(
                Path(tmp),
                source.replace(REQUIRED_SWIFT_TARGET_INFO_PROBE, noisy, 1),
            )
            with self.assertRaisesRegex(CiPolicyError, "structured target info"):
                audit_workflow(workflow_path, pins_path)

    def test_swift_host_probe_cannot_ignore_diagnostics(self) -> None:
        source = DEFAULT_WORKFLOW.read_text(encoding="utf-8")
        required = '          if [[ -s "$swift_identity_stderr" ]]; then\n'
        self.assertIn(required, source)
        with tempfile.TemporaryDirectory() as tmp:
            workflow_path, pins_path = self._write(
                Path(tmp), source.replace(required, "", 1)
            )
            with self.assertRaisesRegex(CiPolicyError, "reject stderr"):
                audit_workflow(workflow_path, pins_path)

    def test_swift_host_probe_cannot_use_internal_frontend_mode(self) -> None:
        source = DEFAULT_WORKFLOW.read_text(encoding="utf-8")
        required = "/usr/bin/swift -print-target-info"
        self.assertIn(required, source)
        with tempfile.TemporaryDirectory() as tmp:
            workflow_path, pins_path = self._write(
                Path(tmp), source.replace(required, "/usr/bin/swift -frontend -version", 1)
            )
            with self.assertRaisesRegex(CiPolicyError, "closed Apple driver"):
                audit_workflow(workflow_path, pins_path)

    def test_swift_host_probe_cannot_accept_empty_identity(self) -> None:
        source = DEFAULT_WORKFLOW.read_text(encoding="utf-8")
        required = (
            '          if [[ -z "$swift_target_info" ]]; then\n'
            '            echo "error: Swift target identity is empty" >&2\n'
            "            exit 1\n"
            "          fi\n"
        )
        self.assertIn(required, source)
        with tempfile.TemporaryDirectory() as tmp:
            workflow_path, pins_path = self._write(
                Path(tmp), source.replace(required, "", 1)
            )
            with self.assertRaisesRegex(CiPolicyError, "pinned target"):
                audit_workflow(workflow_path, pins_path)

    def test_python_site_initialization_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace("python3 -S -B", "python3 -B")
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "site initialization"):
                audit_workflow(workflow_path, pins_path)

    def test_release_tool_tests_require_pinned_identity_tools(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "      - name: Bootstrap policy tools\n"
                "        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' bootstrap-policy-tools\n",
                "",
            ).replace(
                "      - name: Verify policy",
                "      - name: Release tooling\n"
                "        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' release-tool-tests\n"
                "      - name: Verify policy",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "pinned identity tool"):
                audit_workflow(workflow_path, pins_path)

    def test_release_tool_test_gate_must_be_unique(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            release_tests = (
                "      - name: Release tool tests\n"
                "        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' release-tool-tests\n"
            )
            self.assertIn(release_tests, GOOD_WORKFLOW)
            workflow_path, pins_path = self._write(
                Path(tmp), GOOD_WORKFLOW.replace(release_tests, release_tests * 2, 1)
            )
            with self.assertRaisesRegex(
                CiPolicyError,
                "exactly one closed release-tool test gate",
            ):
                audit_workflow(workflow_path, pins_path)

    def test_release_tool_tests_require_strict_apple_toolchain_preflight(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            preflight = (
                "      - name: Assert Apple release toolchain\n"
                "        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' apple-toolchain\n"
            )
            self.assertIn(preflight, GOOD_WORKFLOW)
            workflow_path, pins_path = self._write(
                Path(tmp), GOOD_WORKFLOW.replace(preflight, "", 1)
            )
            with self.assertRaisesRegex(
                CiPolicyError,
                "strict Apple toolchain preflight",
            ):
                audit_workflow(workflow_path, pins_path)

    def test_strict_apple_toolchain_preflight_must_precede_release_tests(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            preflight = (
                "      - name: Assert Apple release toolchain\n"
                "        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' apple-toolchain\n"
            )
            release_tests = (
                "      - name: Release tool tests\n"
                "        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' release-tool-tests\n"
            )
            self.assertIn(preflight, GOOD_WORKFLOW)
            self.assertIn(release_tests, GOOD_WORKFLOW)
            reordered = GOOD_WORKFLOW.replace(preflight, "", 1).replace(
                release_tests,
                release_tests + preflight,
                1,
            )
            workflow_path, pins_path = self._write(Path(tmp), reordered)
            with self.assertRaisesRegex(
                CiPolicyError,
                "before release-tool tests",
            ):
                audit_workflow(workflow_path, pins_path)

    def test_strict_apple_toolchain_preflight_must_follow_identity_bootstrap(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bootstrap = (
                "      - name: Bootstrap policy tools\n"
                "        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' bootstrap-policy-tools\n"
            )
            preflight = (
                "      - name: Assert Apple release toolchain\n"
                "        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' apple-toolchain\n"
            )
            self.assertIn(bootstrap + preflight, GOOD_WORKFLOW)
            reordered = GOOD_WORKFLOW.replace(
                bootstrap + preflight,
                preflight + bootstrap,
                1,
            )
            workflow_path, pins_path = self._write(Path(tmp), reordered)
            with self.assertRaisesRegex(
                CiPolicyError,
                "after identity-tool bootstrap",
            ):
                audit_workflow(workflow_path, pins_path)

    def test_strict_apple_toolchain_preflight_must_be_unique(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            preflight = (
                "      - name: Assert Apple release toolchain\n"
                "        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' apple-toolchain\n"
            )
            self.assertIn(preflight, GOOD_WORKFLOW)
            workflow_path, pins_path = self._write(
                Path(tmp), GOOD_WORKFLOW.replace(preflight, preflight * 2, 1)
            )
            with self.assertRaisesRegex(
                CiPolicyError,
                "exactly one strict Apple toolchain preflight",
            ):
                audit_workflow(workflow_path, pins_path)

    def test_policy_bootstrap_requires_workspace_cargo_input_preparation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "      - name: Prepare Cargo workspace inputs\n"
                "        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' prepare-cargo-workspace-inputs\n",
                "",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "prepare-cargo-workspace-inputs"):
                audit_workflow(workflow_path, pins_path)

    def test_workspace_cargo_inputs_must_precede_policy_bootstrap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            preparation = (
                "      - name: Prepare Cargo workspace inputs\n"
                "        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' prepare-cargo-workspace-inputs\n"
            )
            bootstrap = (
                "      - name: Bootstrap policy tools\n"
                "        run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' bootstrap-policy-tools\n"
            )
            bad = GOOD_WORKFLOW.replace(preparation + bootstrap, bootstrap + preparation)
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "after policy bootstrap"):
                audit_workflow(workflow_path, pins_path)

    def test_shell_test_python_must_disable_site_initialization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tests = Path(tmp)
            (tests / "bad_test.sh").write_text(
                "#!/bin/bash\npython3 - script.py\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(CiPolicyError, "closed Python"):
                audit_shell_test_python_isolation(tests)

            (tests / "bad_test.sh").write_text(
                "#!/bin/bash\npython3 -S -B - script.py\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(CiPolicyError, "closed Python"):
                audit_shell_test_python_isolation(tests)

            (tests / "bad_test.sh").write_text(
                "#!/bin/bash\n"
                'PYTHONDONTWRITEBYTECODE=1 "$CFW_RELEASE_PYTHON_EXECUTABLE" '
                "-I -S -B -W error - <<'PY'\n"
                "raise SystemExit(0)\n"
                "PY\n",
                encoding="utf-8",
            )
            audit_shell_test_python_isolation(tests)

    def test_raw_npm_install_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = GOOD_WORKFLOW.replace(
                "run: ./scripts/run_release_ci_gate.sh --validation-python-executable '${{ steps.validation-python.outputs.python-path }}' prepare-ui-dependencies",
                "run: npm ci",
            )
            workflow_path, pins_path = self._write(Path(tmp), bad)
            with self.assertRaisesRegex(CiPolicyError, "raw npm command"):
                audit_workflow(workflow_path, pins_path)

    def test_missing_workflow_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pins_path = Path(tmp) / "pins.env"
            pins_path.write_text(PINS, encoding="utf-8")
            with self.assertRaisesRegex(CiPolicyError, "workflow is missing"):
                audit_workflow(Path(tmp) / "absent.yml", pins_path)


GATE = (
    "./scripts/run_release_ci_gate.sh --validation-python-executable "
    "'${{ steps.validation-python.outputs.python-path }}'"
)
HOSTED_PREPARE_STEP = f"      - name: Prepare\n        run: {GATE} prepare-cargo-workspace-inputs\n"
HOSTED_BOOTSTRAP_STEP = f"      - name: Bootstrap\n        run: {GATE} bootstrap-policy-tools\n"
HOSTED_AUDIT_STEP = (
    f"      - name: Audit\n        run: {GATE} rust-target-audit --target x86_64-pc-windows-msvc\n"
)
HOSTED_DENY_STEP = (
    f"      - name: Deny\n        run: {GATE} cargo-deny --target x86_64-pc-windows-msvc\n"
)
HOSTED_JOB_BOUNDARY = (
    "    defaults:\n"
    "      run:\n"
    f'        shell: "{REQUIRED_RUN_SHELL}"\n'
)
HOSTED_JOB_WORKFLOW = (
    "name: Windows shared contracts\n\n"
    "on:\n  pull_request:\n\n"
    "jobs:\n"
    "  contracts:\n"
    "    name: Windows x64 shared Rust and UI contracts\n"
    "    runs-on: windows-2025\n"
    "    timeout-minutes: 30\n"
    "    defaults:\n      run:\n        shell: pwsh\n"
    "    steps:\n"
    "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
    "      - name: Check\n        run: cargo test --locked\n"
    "  supply-chain:\n"
    "    name: Windows x64 Rust supply-chain policy\n"
    "    runs-on: xcode-27\n"
    "    timeout-minutes: 45\n"
    + HOSTED_JOB_BOUNDARY
    + "    steps:\n"
    + CHECKOUT_STEP
    + SOURCE_ASSERTION_STEP
    + "      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0\n"
    "        id: validation-python\n"
    "        with:\n"
    '          python-version: "3.14.7"\n'
    "          architecture: arm64\n"
    "          update-environment: false\n"
    + XCODE_OWNERSHIP_STEP
    + REQUIRED_XCODE_RECORD_STEP
    + "\n"
    + "      - uses: dtolnay/rust-toolchain@stable\n"
    "        with:\n"
    '          toolchain: "1.98.1"\n'
    + HOSTED_PREPARE_STEP
    + HOSTED_BOOTSTRAP_STEP
    + HOSTED_AUDIT_STEP
    + HOSTED_DENY_STEP
)


class HostedJobAuditTests(unittest.TestCase):
    def _audit(self, directory: Path, workflow: str) -> tuple[tuple[str, ...], ...]:
        workflow_path = directory / "windows.yml"
        pins_path = directory / "pins.env"
        workflow_path.write_text(workflow, encoding="utf-8")
        pins_path.write_text(PINS, encoding="utf-8")
        return audit_macos_hosted_job(workflow_path, "supply-chain", pins_path)

    def test_hosted_job_returns_its_gate_invocations_in_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(
                self._audit(Path(tmp), HOSTED_JOB_WORKFLOW),
                (
                    ("prepare-cargo-workspace-inputs",),
                    ("bootstrap-policy-tools",),
                    ("rust-target-audit", "--target", "x86_64-pc-windows-msvc"),
                    ("cargo-deny", "--target", "x86_64-pc-windows-msvc"),
                ),
            )

    def test_hosted_job_rejects_each_fail_open_drift(self) -> None:
        drifts = {
            "masked gate": HOSTED_JOB_WORKFLOW.replace(
                "prepare-cargo-workspace-inputs\n", "prepare-cargo-workspace-inputs || true\n"
            ),
            "conditional job": HOSTED_JOB_WORKFLOW.replace(
                "    runs-on: xcode-27\n",
                "    if: ${{ github.ref_protected }}\n    runs-on: xcode-27\n",
            ),
            "foreign runner": HOSTED_JOB_WORKFLOW.replace(
                "    runs-on: xcode-27\n", "    runs-on: macos-15\n"
            ),
            "no job bound": HOSTED_JOB_WORKFLOW.replace("    timeout-minutes: 45\n", ""),
            "loose shell": HOSTED_JOB_WORKFLOW.replace(
                f'        shell: "{REQUIRED_RUN_SHELL}"\n', "        shell: bash\n"
            ),
            "no boundary": HOSTED_JOB_WORKFLOW.replace(HOSTED_JOB_BOUNDARY, ""),
            "drifted Rust": HOSTED_JOB_WORKFLOW.replace(
                'toolchain: "1.98.1"', 'toolchain: "1.99.0"'
            ),
            "drifted Python": HOSTED_JOB_WORKFLOW.replace(
                'python-version: "3.14.7"', 'python-version: "3.14.8"'
            ),
            "no Xcode ownership": HOSTED_JOB_WORKFLOW.replace(XCODE_OWNERSHIP_STEP, ""),
            "no source assertion": HOSTED_JOB_WORKFLOW.replace(SOURCE_ASSERTION_STEP, ""),
            "bootstrap before inputs": HOSTED_JOB_WORKFLOW.replace(
                HOSTED_PREPARE_STEP + HOSTED_BOOTSTRAP_STEP,
                HOSTED_BOOTSTRAP_STEP + HOSTED_PREPARE_STEP,
            ),
            "raw cargo": HOSTED_JOB_WORKFLOW.replace(
                HOSTED_DENY_STEP,
                "      - name: Raw\n        run: cargo deny check\n" + HOSTED_DENY_STEP,
            ),
            "no gates": HOSTED_JOB_WORKFLOW.replace(
                HOSTED_PREPARE_STEP + HOSTED_BOOTSTRAP_STEP + HOSTED_AUDIT_STEP + HOSTED_DENY_STEP,
                "      - name: Nothing\n        run: /bin/true\n",
            ),
        }
        for label, drifted in drifts.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                self.assertNotEqual(drifted, HOSTED_JOB_WORKFLOW)
                with self.assertRaises(CiPolicyError):
                    self._audit(Path(tmp), drifted)

    def test_hosted_job_must_exist_in_the_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workflow_path = Path(tmp) / "windows.yml"
            pins_path = Path(tmp) / "pins.env"
            workflow_path.write_text(
                HOSTED_JOB_WORKFLOW.replace("  supply-chain:\n", "  policy:\n"),
                encoding="utf-8",
            )
            pins_path.write_text(PINS, encoding="utf-8")
            with self.assertRaisesRegex(CiPolicyError, "declares no job 'supply-chain'"):
                audit_macos_hosted_job(workflow_path, "supply-chain", pins_path)


if __name__ == "__main__":
    unittest.main()
