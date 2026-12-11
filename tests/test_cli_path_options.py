"""String path parameters keep str values and shell file completion; options read <path> in help."""

import importlib
from typing import Any
lazy from pathlib import Path

import pytest
import typer
from typer.core import TyperOption
from typer_command_cache import cached_command


class TestStringPathParameters:
    @pytest.mark.parametrize(
        "module, operation, names",
        [
            ("verify.test", None, ("target_bin",)),
            ("verify.cli", None, ("file", "output_path", "batch_dir")),
            ("skeleton", None, ("output", "append")),
            ("depgraph", None, ("output",)),
            ("library.gen_flirt_pat", None, ("lib_path", "output")),
            ("binary.discover", None, ("output",)),
            ("source.rehome", None, ("from_file", "to_file")),
            ("source.merge", None, ("sources", "output")),
            ("matching.cli", "run", ("inc", "lib", "out_dir", "extra_seed", "collect_pairs")),
            ("matching.cli", "batch", ("collect_pairs",)),
            ("matching.cli", "flags", ("inc",)),
            ("verify.test", None, ("batch_dir",)),
            ("intake", None, ("binary",)),
            ("binary.cfg", "target add", ("binary",)),
            ("toolchain_cli", "detect", ("binary",)),
            ("binary.pdb_info", "show", ("binary",)),
            ("binary.pdb_info", "import-cflags", ("binary",)),
            ("library.cli", "show", ("directory",)),
            ("library.cli", "list", ("root",)),
            ("library.cli", "set", ("directory",)),
            ("library.cli", "remove", ("directory",)),
            ("buildsys.residue", None, ("built", "baseline", "new_baseline")),
            ("source.merge_sweep", None, ("audit",)),
        ],
    )
    def test_paths_keep_strings_and_offer_native_path_completion(
        self, tmp_path: Path, module: str, operation: str | None, names: tuple[str, ...]
    ) -> None:
        command: Any = cached_command(importlib.import_module(f"rebrew.{module}").app)
        if operation is not None:
            for name in operation.split():
                command = command.commands[name]
        params = {param.name: param for param in command.params}
        context = typer._click.core.Context(command)
        for name in names:
            param = params[name]
            candidate = str(tmp_path / "new path")
            many = param.multiple or param.nargs == -1
            value = param.process_value(context, [candidate] if many else candidate)
            # A string return keeps direct Python callers and structured JSON fields stable.
            assert (list(value) if many else [value]) == [candidate], (module, operation, name)
            assert all(type(item) is str for item in (value if many else [value]))
            # No completion items: the shell completes file names.
            assert param.shell_complete(context, "x") == []
            # An option's help names its value a path; an argument's shows its name.
            if isinstance(param, TyperOption):
                assert param.display_type_rich(context) == "<path>", (module, operation, name)
