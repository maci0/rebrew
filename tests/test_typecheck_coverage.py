"""The ty gate's own coverage: what it checks, and that it never checks less.

``[tool.ty.src] include`` is an allowlist: ``src/rebrew`` and ``tools`` are named as
directories, but every ``tests/`` module has to be listed one by one.  Removing
an entry therefore narrows the type check with nothing else in the tree noticing
— ty is handed a smaller tree, reports less, and the job stays green.  The
policy the config itself states is "add a module here as it comes clean rather
than relaxing the gate for the tree", so the checked set is a floor that may
only rise.

``CHECKED_TESTS`` pins that floor.  It holds the modules that were clean when
this gate landed; a module is added to the list as it comes clean and never
taken out, so a shrinking list is a regression the diff shows.  Renaming a
test means renaming its entry in ``include`` and this tuple in the same change.
"""

from __future__ import annotations

import tomllib
from collections import Counter
from functools import cache
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = ROOT / "pyproject.toml"

# The tests/ modules [tool.ty.src] include covered when this gate landed.  A module
# comes off this list only by being deleted, and the same commit has to drop it
# from the allowlist.
CHECKED_TESTS: frozenset[str] = frozenset(
    {
        "bin_util.py",
        "cache_util.py",
        "parse_util.py",
        "html_validate.py",
        "meta_path_hook.py",
        "pytest_ansi_env.py",
        "test_alignment.py",
        "test_annotation_roundtrip.py",
        "test_analysis_capture_inventory.py",
        "test_apply_relocations.py",
        "test_address_anchors.py",
        "test_asm.py",
        "test_asm_cfg.py",
        "test_ast_engine.py",
        "test_batch.py",
        "test_binsync_export.py",
        "test_binsync_state.py",
        "test_cache_cli.py",
        "test_calibrate_bss.py",
        "test_catalog.py",
        "test_catalog_models.py",
        "test_catalog_registry.py",
        "test_catalog_registry_build.py",
        "test_catalog_resilience.py",
        "test_cfg_ged.py",
        "test_check_layering.py",
        "test_check_sdist_wheel.py",
        "test_ci_pins.py",
        "test_c_compile_cost.py",
        "test_cli_help_copy.py",
        "test_cli_visual.py",
        "test_cmake_flags.py",
        "test_cmake_sources.py",
        "test_coff_reloc.py",
        "test_compile_classify.py",
        "test_compile_context.py",
        "test_compile_extract_compare.py",
        "test_context.py",
        "test_core.py",
        "test_cu_map_cli.py",
        "test_corpus_sweep.py",
        "test_coverage_db.py",
        "test_coverage_project.py",
        "test_coverage_toml.py",
        "test_crypto_scan.py",
        "test_check_cflags.py",
        "test_data_annotations.py",
        "test_data_layout.py",
        "test_depgraph_focus_unicode.py",
        "test_detect_cycles_unit.py",
        "test_docs_hygiene.py",
        "test_docs_links.py",
        "test_document_unmatched.py",
        "test_elf_fixture.py",
        "test_env_docs.py",
        "test_errors.py",
        "test_external_libs.py",
        "test_extract.py",
        "test_findings.py",
        "test_fixup.py",
        "test_flirt.py",
        "test_flirt_sigs.py",
        "test_guardrails.py",
        "test_import_cycles.py",
        "test_inline_strings.py",
        "test_link_order.py",
        "test_link_sweep.py",
        "test_link_tools.py",
        "test_lint_cflags.py",
        "test_lint_deep.py",
        "test_lint_rules.py",
        "test_pytest_log_isolation.py",
        "test_main.py",
        "test_markers_toml_source.py",
        "test_match_fix_blocker.py",
        "test_match_parsing.py",
        "test_merge.py",
        "test_metadata_doc.py",
        "test_mutator_levers.py",
        "test_metadata_sets.py",
        "test_nested_dirs.py",
        "test_new_commands.py",
        "test_normalize_sdist.py",
        "test_onboarding.py",
        "test_order_sources.py",
        "test_ops.py",
        "test_orphans.py",
        "test_pe_symbols.py",
        "test_probe.py",
        "test_project_toml_example.py",
        "test_property_float_const.py",
        "test_property_ghidra_cli_backend.py",
        "test_property_pe_info.py",
        "test_property_unshare_tar.py",
        "test_provenance_tags.py",
        "test_public_surface.py",
        "test_project_targets.py",
        "test_property_include_specs.py",
        "test_property_review_fixes.py",
        "test_prove_coverage.py",
        "test_reccmp_adaptations.py",
        "test_refactor.py",
        "test_render_skills.py",
        "test_resource.py",
        "test_rename_identifier.py",
        "test_security_scan.py",
        "test_security_snapshot.py",
        "test_snapshot_mutations.py",
        "test_skill_commands_validate.py",
        "test_skills_extended.py",
        "test_skills_sync.py",
        "test_solutions.py",
        "test_source_ext.py",
        "test_span_contains.py",
        "test_split.py",
        "test_startup_blas.py",
        "test_strings.py",
        "test_struct_parser.py",
        "test_struct_parser_extended.py",
        "test_sync_decomp_flags.py",
        "test_symbol_addrs.py",
        "test_sqlite_capture.py",
        "test_sync_validate.py",
        "test_sync_pull_data.py",
        "test_wibo.py",
        "test_target_defaults.py",
        "test_temp_dir_prefixes.py",
        "test_text_audit.py",
        "test_theme.py",
        "test_toolchain_detect_codegen.py",
        "test_types_cli.py",
        "test_switch.py",
        "test_types.py",
        "test_verify_text.py",
        "test_verify_watch.py",
        "test_vocabulary.py",
        "test_workspace_config.py",
        "test_workspace_public_api.py",
        "test_workspace_va.py",
        "test_xrefs.py",
        "test_archives.py",
        "test_bench_source_scans.py",
        "test_bench_optimized_refusal.py",
        "test_cache_json_limits.py",
        "test_c_statement_macros.py",
        "test_coverage_input_compat.py",
        "test_data_definition_hash.py",
        "test_identity_file_symlink.py",
        "test_matcher_lazy_exports.py",
        "test_pe_historical_arches.py",
        "test_readability.py",
        "test_reaching_defs.py",
        "test_source_paths.py",
        "test_stmt_walk.py",
        "test_telemetry.py",
        "test_telemetry_dropped.py",
        "test_op_budget.py",
        "test_relative_includes.py",
        "test_data_patch.py",
        "test_prove_strings.py",
        "test_lzexe.py",
        "test_stack_cmp.py",
        "test_verify_exports.py",
        "test_perf10_metadata.py",
        "perf10_util.py",
        "thread_util.py",
        "binsync_peer.py",
        "cli_json.py",
        "conftest.py",
        "decompiler_engine.py",
        "fake_runtime.py",
        "fork_server_preempted.py",
        "fuzz_coverage_toml.py",
        "fuzz_harness.py",
        "fuzz_metadata_doc.py",
        "fuzz_project_archive.py",
        "hash_seeds.py",
        "fuzz_seeds.py",
        "recompile_stub.py",
        "session_cache.py",
        "source_util.py",
        "status_util.py",
        "stmt_walk.py",
        "tree_snapshot.py",
        "pe_layout_worker.py",
        "fuzz_arch_coff.py",
        "fuzz_binary_imports.py",
        "fuzz_binsync_serial.py",
        "fuzz_discover_eh.py",
        "fuzz_flirt_pat.py",
        "fuzz_lzexe_dfm.py",
        "fuzz_mz.py",
        "fuzz_ne_analysis.py",
        "fuzz_obj_symbol.py",
        "fuzz_signature_parser.py",
        "fuzz_xtensa.py",
        "fuzz_build_check.py",
        "fuzz_c_parser.py",
        "fuzz_security_scan.py",
        "fuzz_struct_recover.py",
        "fuzz_pe_image.py",
        "fuzz_pdb_export.py",
        "fuzz_rich_header.py",
        "fuzz_ne_omf.py",
        "fuzz_pe_headers.py",
        "fuzz_splat_config.py",
        "fuzz_pe_symbols.py",
        "fuzz_link_map.py",
        "test_binding_history_scale.py",
        "test_call_progress.py",
        "test_checkpoint.py",
        "test_drop_dead_casts.py",
        "test_fuzz_struct_recover.py",
        "test_fuzz_security_scan.py",
        "test_fuzz_pe_image.py",
        "test_fuzz_pdb_export.py",
        "test_fuzz_rich_header.py",
        "test_fuzz_binary_strings.py",
        "test_fuzz_coverage_input.py",
        "test_fuzz_layout_meta.py",
        "test_fuzz_ne_slice.py",
        "test_fuzz_pdb_catalog.py",
        "test_fuzz_pe_info.py",
        "test_fuzz_rendered_toml.py",
        "test_fuzz_residue.py",
        "test_fuzz_harnesses.py",
        "fuzz_resource.py",
        "fuzz_skills_frontmatter.py",
        "fuzz_flirt_sig.py",
        "test_property_resource.py",
        "test_property_skills.py",
        "test_property_flirt_sig.py",
        "test_property_address_anchors.py",
        "test_property_c_ast.py",
        "test_property_import_table.py",
        "test_property_layout_meta.py",
        "test_property_ne_slice.py",
        "test_property_pe_symbols.py",
        "test_property_security_scan.py",
        "test_property_signature_parser.py",
        "test_prove_soundness.py",
        "test_inventory_repair.py",
        "test_metadata_carry.py",
        "test_property_binsync_serial.py",
        "test_property_data_metadata.py",
        "test_property_ne_analysis_fuzz.py",
        "test_property_pe_image.py",
        "test_property_project_config.py",
        "test_property_pseudo_c.py",
        "test_property_relocations.py",
        "test_property_rich_header.py",
        "test_layout_meta.py",
        "test_property_crypto_scan.py",
        "test_property_inline_strings.py",
        "test_property_residue.py",
        "test_property_source_provenance.py",
        "test_property_symbols.py",
        "test_similarity_metadata.py",
        "test_property_binary_strings.py",
        "test_property_build_check.py",
        "test_property_coff_load.py",
        "test_property_link_map.py",
        "test_property_mz_loader.py",
        "test_property_verify_hash.py",
        "test_property_vtordisp.py",
        "test_splat_config.py",
        "test_lib_inspect.py",
        "test_library_override_routing.py",
        "test_link_anchors.py",
        "test_linked_exact.py",
        "test_metadata_identity_clear.py",
        "test_metadata_promote_kind.py",
        "test_metadata_replication.py",
        "test_object_evidence.py",
        "test_perf10_formats.py",
        "test_perf10_workflow.py",
        "test_platforms.py",
        "test_project_archive.py",
        "test_pytest_workers.py",
        "test_rendered_toml.py",
        "test_review_fixes.py",
        "test_source_bindings.py",
        "test_source_consolidate.py",
        "test_source_contracts.py",
        "test_source_fixture_writes.py",
        "test_source_guard_context.py",
        "test_source_organization.py",
        "test_source_provenance.py",
        "test_source_scan_hotpaths.py",
        "test_source_units.py",
        "test_target_result_cache.py",
        "test_terminal_layout.py",
        "test_tu_data_check.py",
        "test_type_metadata.py",
        "test_validate_skill_commands.py",
        "test_verify_placement.py",
        "test_workspace_names.py",
        "test_pe_layout_cache.py",
        "test_rename_batch.py",
        "test_rename_targets.py",
        "test_binary_fixtures.py",
        "test_cli_round2_runtime.py",
        "test_data_scan.py",
        "test_decompme_concurrent.py",
        "test_lib_presence.py",
        "test_reloc_diff.py",
        "test_status_history.py",
        "test_data_status.py",
        "test_flag_search_op.py",
        "test_source_cflags.py",
        "test_binary_loader_lang.py",
        "test_build_db.py",
        "test_c_parser_declarators.py",
        "test_cache_cli_extended.py",
        "test_catalog_cli.py",
        "test_config_extended.py",
        "test_delphi16.py",
        "test_diff.py",
        "test_guild_tooling.py",
        "test_help_accuracy.py",
        "test_idempotency.py",
        "test_metadata_hotpaths.py",
        "test_ne_info_and_readset_limits.py",
        "test_ne_relocations.py",
        "test_perf10_analysis.py",
        "test_rehome.py",
        "test_relocations.py",
        "test_signature_parser.py",
        "test_similar_cli.py",
        "test_source_anchors.py",
        "test_source_rehome.py",
        "test_symbolize.py",
        "test_target_module.py",
        "test_toolchain_roundtrip.py",
        "test_toolchain_withdrawn.py",
        "test_vendor.py",
        "test_memory_cap.py",
        "test_pak_extract.py",
        "test_session_cache.py",
        "test_thread_util.py",
    }
)


@cache
def _pyproject() -> Any:
    """Parsed ``pyproject.toml``; ty-scope tests re-read the same manifest."""
    return tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))


@cache
def _ty_files() -> tuple[str, ...]:
    """``[tool.ty.src] include`` paths; several ty-scope tests re-read pyproject."""
    files: list[str] = _pyproject()["tool"]["ty"]["src"]["include"]
    return tuple(files)


class TestRuffScope:
    def test_b008_waived_only_for_src(self) -> None:
        """B008 stays global; only the Typer-call-default tree is waived.

        The waiver is per-file under ``src/rebrew/`` (verified
        zero-finding on tools/ and tests/ with
        ``ruff check --isolated --select B008 tools tests``), so a new
        call-default anywhere else fails the gate instead of passing
        under a global ignore.
        """
        lint = _pyproject()["tool"]["ruff"]["lint"]
        assert "B008" not in lint["ignore"]
        assert lint["per-file-ignores"]["src/rebrew/**"] == ["B008"]


class TestTyScope:
    def test_library_and_tools_are_checked_whole(self) -> None:
        """A directory entry, not a file list: narrowing these has the same effect."""
        files = _ty_files()
        assert "src/rebrew" in files
        assert "tools" in files

    def test_checked_test_modules_never_shrink(self) -> None:
        files = _ty_files()
        listed = {Path(f).name for f in files if f.startswith("tests/")}
        missing = sorted(CHECKED_TESTS - listed)
        assert not missing, (
            "tests/ modules dropped from the ty allowlist, which the gate cannot "
            f"see through: {missing}"
        )

    def test_every_listed_test_module_exists(self) -> None:
        """A renamed or deleted module left in files is a hole in the gate."""
        missing = sorted(
            f for f in _ty_files() if f.startswith("tests/") and not (ROOT / f).is_file()
        )
        assert not missing, f"ty include entries with no file on disk: {missing}"

    def test_no_duplicate_files_entries(self) -> None:
        """Each module is listed once, so a rename or deletion edits one entry."""
        files = _ty_files()
        dupes = sorted(path for path, n in Counter(files).items() if n > 1)
        assert not dupes, f"duplicate [tool.ty.src] include entries: {dupes}"

    def test_ty_rules_keep_default_severities(self) -> None:
        """Only the promoted defect/dead-code rules override ty's defaults."""
        config = _pyproject()
        assert config["tool"]["ty"]["rules"] == {
            "ambiguous-protocol-member": "error",
            "blanket-ignore-comment": "error",
            "deprecated": "error",
            "division-by-zero": "error",
            "disjoint-cast": "error",
            "dynamic-function-decorator-return": "error",
            "experimental-syntax": "error",
            "ineffective-final": "error",
            "invalid-enum-member-annotation": "error",
            "invalid-type-arguments": "error",
            "invalid-type-form": "error",
            "invalid-ignore-comment": "error",
            "invalid-legacy-positional-parameter": "error",
            "invalid-named-tuple-override": "error",
            "mismatched-enum-name": "error",
            "mismatched-namedtuple-name": "error",
            "mismatched-newtype-name": "error",
            "mismatched-paramspec-name": "error",
            "mismatched-sentinel-name": "error",
            "mismatched-type-alias-name": "error",
            "mismatched-typeddict-name": "error",
            "mismatched-typevar-name": "error",
            "mismatched-typevartuple-name": "error",
            "missing-direct-dependency": "error",
            "missing-override-decorator": "error",
            "missing-type-argument": "error",
            "possibly-missing-implicit-call": "error",
            "possibly-missing-import": "error",
            "possibly-missing-submodule": "error",
            "pydantic-discarded-extra-argument": "error",
            "redundant-cast": "error",
            "redundant-condition": "error",
            "redundant-final-classvar": "error",
            "renamed-rule-in-ignore-comment": "error",
            "single-overload": "error",
            "subclass-of-dataclass-with-order": "error",
            "suspicious-type-is-narrowing": "error",
            "truthiness-test-of-callable": "error",
            "truthiness-test-of-iterable": "error",
            "undefined-reveal": "error",
            "unknown-rule-in-ignore-comment": "error",
            "unresolved-global": "error",
            "unsupported-base": "error",
            "unsupported-dynamic-base": "error",
            "unused-awaitable": "error",
            "unused-ignore-comment": "error",
            "unused-type-ignore-comment": "error",
            "unsound-yield": "error",
            "useless-overload-body": "error",
        }
