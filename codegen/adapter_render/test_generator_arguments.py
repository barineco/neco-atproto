from __future__ import annotations

import ast
import contextlib
import io
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import render


class GeneratorArgumentsTests(unittest.TestCase):
    def test_explicit_sources_resolve_to_absolute_paths(self):
        source, protocol, permission, profile, output = map(
            Path, ("source", "protocol", "permission", "profile", "output")
        )
        arguments = render.generator_arguments(source, protocol, permission, profile, output)
        self.assertEqual(
            arguments,
            [
                "render",
                "--source", str(source.resolve()),
                "--protocol-source", str(protocol.resolve()),
                "--permission-source", str(permission.resolve()),
                "--profile-source", str(profile.resolve()),
                "--output", str(output.resolve()),
            ],
        )
        self.assertEqual(arguments.count("--permission-source"), 1)
        self.assertEqual(arguments.count("--profile-source"), 1)

    def test_outer_cli_passes_its_permission_and_profile_sources_to_generator(self):
        argv = [
            "render.py",
            "--source", "source",
            "--protocol-source", "protocol",
            "--permission-source", "permission",
            "--profile-source", str(render.ROOT / "codegen/inputs/profile"),
        ]
        with patch.object(sys, "argv", argv), patch.object(
            render, "validate_permission_source", return_value={}
        ), patch.object(render, "command") as command, patch.object(
            render, "render_all", return_value={"counts": {}, "digests": {}, "materialized_scope_digest": "0" * 64}
        ), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(render.main(), 0)
        first_call = command.call_args_list[0].args[0]
        self.assertEqual(first_call[first_call.index("--permission-source") + 1], str(Path("permission").resolve()))
        self.assertEqual(first_call[first_call.index("--profile-source") + 1], str((render.ROOT / "codegen/inputs/profile").resolve()))
        self.assertEqual(first_call.count("--permission-source"), 1)
        second_call = command.call_args_list[1].args[0]
        self.assertEqual(second_call[second_call.index("--") + 1], "goal-catalog")

    def test_outer_cli_defaults_to_vendored_codegen_inputs(self):
        argv = ["render.py"]
        with patch.object(sys, "argv", argv), patch.object(
            render, "validate_permission_source", return_value={}
        ) as validate_permission, patch.object(render, "command") as command, patch.object(
            render, "render_all", return_value={"counts": {}, "digests": {}, "materialized_scope_digest": "0" * 64}
        ), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(render.main(), 0)
        validate_permission.assert_called_once_with(
            render.ROOT / "codegen/inputs/permission",
            render.ROOT / "codegen/inputs/lexicon",
            render.ROOT / "codegen/inputs/protocol",
        )
        first_call = command.call_args_list[0].args[0]
        self.assertEqual(first_call[first_call.index("--profile-source") + 1], str((render.ROOT / "codegen/inputs/profile").resolve()))

    def test_manifest_generator_command_records_permission_and_profile_inputs(self):
        tree = ast.parse(Path(render.__file__).read_text())
        commands = [
            value
            for node in ast.walk(tree)
            if isinstance(node, ast.Dict)
            for key, value in zip(node.keys, node.values)
            if isinstance(key, ast.Constant) and key.value == "generator"
        ]
        self.assertEqual(len(commands), 1)
        arguments = [item.value for item in commands[0].elts if isinstance(item, ast.Constant)]
        self.assertEqual(arguments[arguments.index("--permission-source") + 1], "<permission-source>")
        self.assertEqual(arguments[arguments.index("--profile-source") + 1], "<profile-source>")

    def test_demand_flag_is_forwarded_to_generator_arguments(self):
        source, protocol, permission, profile, output, demand = map(
            Path, ("source", "protocol", "permission", "profile", "output", "demand.json")
        )
        arguments = render.generator_arguments(
            source, protocol, permission, profile, output, demand=demand
        )
        self.assertEqual(
            arguments[arguments.index("--demand") + 1],
            str(demand.resolve()),
        )


if __name__ == "__main__":
    unittest.main()
