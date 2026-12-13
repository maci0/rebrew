"""Centralised project configuration loader for rebrew.

Reads ``rebrew-project.toml`` from the project root and resolves settings for
the selected target. Targets can share binaries and source roots. Settings in
``[targets.<name>.compiler]`` override the corresponding ``[compiler]`` keys.

Usage in any tool::

    from rebrew.config import load_config

    cfg = load_config()                  # default target
    bin_path = cfg.target_binary         # Path object
    src_dir  = cfg.reversed_dir          # Path object
    arch     = cfg.arch                  # "x86_32"
    base     = cfg.image_base            # int (0 when undetected)

To load a specific target::

    cfg = load_config(target="client_exe")
"""

from __future__ import annotations

lazy from rebrew.config.address_comments import (
    ADDRESS_COMMENT_BODY_MAX_CHARS,
    DEFAULT_ADDRESS_COMMENTS,
    WORKER_ADDRESS_COMMENTS_ENV,
    AddressCommentFormat,
    address_comments_for_file,
    check_address_comment_pattern,
    check_project_address_comment_patterns,
    parse_address_comment_format,
    worker_address_comments,
)
lazy from rebrew.config.constants import (
    ALLOW_PRIVATE_DOWNLOAD_ENV,
    ARCH_PRESETS,
    DECOMPME_API_ENV,
    DEFAULT_ADDRESS_COMMENT_REGEX,
    DEFAULT_COMPILE_TIMEOUT,
    DEFAULT_CONTENT_WINDOW,
    DEFAULT_LINT_MAX_LINE_LENGTH,
    DEFAULT_PROJECT_JOBS,
    DEFAULT_RECOMPILE_CONCURRENCY,
    DEFAULT_RECOMPILE_RETRIES,
    FUNCTION_STRUCTURE_JSON,
    KNOWN_FORMATS,
    KNOWN_PROJECT_KEYS,
    KNOWN_TARGET_KEYS,
    KUNA_SPECS_ENV,
    LLM_PROJECT_ENDPOINT_TRUST_ENV,
    METADATA_FILENAME,
    OTLP_ALLOW_HTTP_ENV,
    OTLP_ENDPOINT_ENV,
    REBREW_FLIRT_SIGS_DIR_ENV,
    REBREW_PROJECTS_ROOT_ENV,
    REBREW_SKILLS_DIR_ENV,
    RECOMPILE_PROJECT_ENDPOINT_TRUST_ENV,
    TOOLCHAIN_OVERLAY_ENV,
    XVFB_DISPLAY_ENV,
    ConfigWarning,
    LinkConfig,
    arch_byte_order,
    arch_is_big_endian,
    arch_padding_bytes,
    arch_pointer_size,
    profile_flags_style,
    project_toml_lock,
)
lazy from rebrew.config.constants import DEFAULT_LLM_MAX_REQUESTS as DEFAULT_LLM_MAX_REQUESTS
lazy from rebrew.config.constants import DEFAULT_LLM_MAX_TOKENS as DEFAULT_LLM_MAX_TOKENS
lazy from rebrew.config.constants import DEFAULT_LLM_TIMEOUT as DEFAULT_LLM_TIMEOUT
lazy from rebrew.config.constants import GHIDRA_MCP_ENDPOINT_ENV as GHIDRA_MCP_ENDPOINT_ENV
lazy from rebrew.config.constants import HOSTNAME_RE as HOSTNAME_RE
lazy from rebrew.config.constants import KEY_CONTROL_RE as KEY_CONTROL_RE
lazy from rebrew.config.constants import KNOWN_CACHE_KEYS as KNOWN_CACHE_KEYS
lazy from rebrew.config.constants import KNOWN_COMPILER_KEYS as KNOWN_COMPILER_KEYS
lazy from rebrew.config.constants import KNOWN_LINK_KEYS as KNOWN_LINK_KEYS
lazy from rebrew.config.constants import KNOWN_LINT_KEYS as KNOWN_LINT_KEYS
lazy from rebrew.config.constants import KNOWN_LLM_KEYS as KNOWN_LLM_KEYS
lazy from rebrew.config.constants import KNOWN_TOP_KEYS as KNOWN_TOP_KEYS
lazy from rebrew.config.constants import MAX_CACHE_SIZE_LIMIT_MIB as MAX_CACHE_SIZE_LIMIT_MIB
lazy from rebrew.config.constants import MAX_COMPILE_TIMEOUT as MAX_COMPILE_TIMEOUT
lazy from rebrew.config.constants import MAX_LLM_MAX_REQUESTS as MAX_LLM_MAX_REQUESTS
lazy from rebrew.config.constants import MAX_LLM_MAX_TOKENS as MAX_LLM_MAX_TOKENS
lazy from rebrew.config.constants import MAX_LLM_TIMEOUT as MAX_LLM_TIMEOUT
lazy from rebrew.config.constants import MAX_OPS_CONCURRENCY as MAX_OPS_CONCURRENCY
lazy from rebrew.config.constants import MAX_OPS_DOWNLOAD_BYTES as MAX_OPS_DOWNLOAD_BYTES
lazy from rebrew.config.constants import MAX_PROJECT_JOBS as MAX_PROJECT_JOBS
lazy from rebrew.config.constants import MAX_RECOMPILE_CONCURRENCY as MAX_RECOMPILE_CONCURRENCY
lazy from rebrew.config.constants import MAX_RECOMPILE_RETRIES as MAX_RECOMPILE_RETRIES
lazy from rebrew.config.constants import SHA256_HEX_RE as SHA256_HEX_RE
lazy from rebrew.config.constants import STRICT_REPLIES_ENV as STRICT_REPLIES_ENV
lazy from rebrew.config.constants import config_warn as config_warn
lazy from rebrew.config.env import DEFAULT_LOG_LEVEL as DEFAULT_LOG_LEVEL
lazy from rebrew.config.env import (
    PE_RUNNERS,
    check_env_absolute_path,
    check_env_binsync_python,
    check_env_cache_home,
    check_env_dir,
    check_env_display,
    check_env_display_name,
    check_env_github_token,
    check_env_insecure_cluster_host,
    check_env_job_compile_socket,
    check_env_job_docker_image,
    check_env_job_token,
    check_env_jobs_addr,
    check_env_llm_api_key,
    check_env_managed_compile_limit,
    check_env_managed_compilers,
    check_env_managed_recompile_url,
    check_env_no_color,
    check_env_ops_allowed_hosts,
    check_env_ops_existing_dir,
    check_env_ops_positive_int,
    check_env_ops_token,
    check_env_positive_int,
    check_env_progress_fd,
    check_env_rebrew_executable,
    check_env_recompile_api_key,
    check_env_recompile_attribution,
    check_env_remote_compiles_ledger,
    check_env_source_date_epoch,
    check_env_ssl_cert_dir,
    check_env_ssl_cert_file,
    check_env_toolchain_pin,
    check_env_toolchains_dir,
    check_env_traceparent,
    check_env_unix_socket_path,
    check_env_unix_time,
    check_env_wineprefix,
    check_env_xauthority,
    check_env_xvfb_auth,
    env_dir_path,
    env_knob_errors,
    env_knob_parsers,
    expand_env_path,
    insecure_endpoint_message,
    insecure_recompile_endpoint_message,
    is_key_safe_endpoint,
    is_loopback_host,
    llm_max_requests,
    llm_max_tokens,
    llm_timeout,
    parse_bool,
    parse_env_bool,
    parse_env_log_level,
    pe_runner_name,
    pe_runner_override,
    project_endpoint_allowed,
    source_date_epoch,
    validate_http_url,
    validate_llm_model,
    warn_env_dir,
)
lazy from rebrew.config.project import (
    WORKER_MAX_JOBS_ENV,
    ProjectConfig,
    compiler_dir,
    detect_crt_sources,
    find_root,
    load_compile_cache_config,
    load_config,
    reference_binaries,
    validate_source_directories,
    worker_jobs_limit,
    worker_max_jobs,
)
lazy from rebrew.config.project import detect_binary_layout as detect_binary_layout
lazy from rebrew.config.project import pe_header_layout as pe_header_layout
lazy from rebrew.config.schema import DEFINE_NAME_RE as DEFINE_NAME_RE
lazy from rebrew.config.schema import as_str as as_str
lazy from rebrew.config.schema import as_table as as_table
lazy from rebrew.config.schema import (
    check_project_document,
    inventory_path_for,
    load_project_toml,
    project_default_target,
    read_project_toml,
    save_project_toml,
    target_module,
    validate_target_name,
)
lazy from rebrew.config.schema import normalized_targets as normalized_targets
lazy from rebrew.config.schema import parse_defines as parse_defines
lazy from rebrew.config.schema import parse_hex_dict as parse_hex_dict
lazy from rebrew.config.schema import parse_int_list as parse_int_list
lazy from rebrew.config.schema import parse_optional_int as parse_optional_int
lazy from rebrew.config.schema import parse_source_ext as parse_source_ext
lazy from rebrew.config.schema import parse_str_dict as parse_str_dict
lazy from rebrew.config.schema import parse_str_list as parse_str_list
lazy from rebrew.config.schema import parse_va_ranges as parse_va_ranges
lazy from rebrew.config.schema import positive_int as positive_int
lazy from rebrew.config.schema import required_path as required_path
lazy from rebrew.config.schema import resolve_path as resolve_path
lazy from rebrew.config.schema import safe_int as safe_int
lazy from rebrew.config.schema import split_compiler_runner as split_compiler_runner
lazy from rebrew.config.schema import target_module_value as target_module_value
lazy from rebrew.errors import (
    ConfigError,
    ConfigKeyError,
    ConfigNotFoundError,
    RebrewError,
)

__all__ = [
    "ADDRESS_COMMENT_BODY_MAX_CHARS",
    "ALLOW_PRIVATE_DOWNLOAD_ENV",
    "ARCH_PRESETS",
    "DECOMPME_API_ENV",
    "DEFAULT_ADDRESS_COMMENTS",
    "DEFAULT_ADDRESS_COMMENT_REGEX",
    "DEFAULT_COMPILE_TIMEOUT",
    "DEFAULT_CONTENT_WINDOW",
    "DEFAULT_LINT_MAX_LINE_LENGTH",
    "DEFAULT_PROJECT_JOBS",
    "DEFAULT_RECOMPILE_CONCURRENCY",
    "DEFAULT_RECOMPILE_RETRIES",
    "FUNCTION_STRUCTURE_JSON",
    "KNOWN_FORMATS",
    "KNOWN_PROJECT_KEYS",
    "KNOWN_TARGET_KEYS",
    "KUNA_SPECS_ENV",
    "LLM_PROJECT_ENDPOINT_TRUST_ENV",
    "METADATA_FILENAME",
    "OTLP_ALLOW_HTTP_ENV",
    "OTLP_ENDPOINT_ENV",
    "PE_RUNNERS",
    "REBREW_FLIRT_SIGS_DIR_ENV",
    "REBREW_PROJECTS_ROOT_ENV",
    "REBREW_SKILLS_DIR_ENV",
    "RECOMPILE_PROJECT_ENDPOINT_TRUST_ENV",
    "TOOLCHAIN_OVERLAY_ENV",
    "WORKER_ADDRESS_COMMENTS_ENV",
    "WORKER_MAX_JOBS_ENV",
    "XVFB_DISPLAY_ENV",
    "AddressCommentFormat",
    "ConfigError",
    "ConfigKeyError",
    "ConfigNotFoundError",
    "ConfigWarning",
    "LinkConfig",
    "ProjectConfig",
    "RebrewError",
    "address_comments_for_file",
    "arch_byte_order",
    "arch_is_big_endian",
    "arch_padding_bytes",
    "arch_pointer_size",
    "check_address_comment_pattern",
    "check_env_absolute_path",
    "check_env_binsync_python",
    "check_env_cache_home",
    "check_env_dir",
    "check_env_display",
    "check_env_display_name",
    "check_env_github_token",
    "check_env_insecure_cluster_host",
    "check_env_job_compile_socket",
    "check_env_job_docker_image",
    "check_env_job_token",
    "check_env_jobs_addr",
    "check_env_llm_api_key",
    "check_env_managed_compile_limit",
    "check_env_managed_compilers",
    "check_env_managed_recompile_url",
    "check_env_no_color",
    "check_env_ops_allowed_hosts",
    "check_env_ops_existing_dir",
    "check_env_ops_positive_int",
    "check_env_ops_token",
    "check_env_positive_int",
    "check_env_progress_fd",
    "check_env_rebrew_executable",
    "check_env_recompile_api_key",
    "check_env_recompile_attribution",
    "check_env_remote_compiles_ledger",
    "check_env_source_date_epoch",
    "check_env_ssl_cert_dir",
    "check_env_ssl_cert_file",
    "check_env_toolchain_pin",
    "check_env_toolchains_dir",
    "check_env_traceparent",
    "check_env_unix_socket_path",
    "check_env_unix_time",
    "check_env_wineprefix",
    "check_env_xauthority",
    "check_env_xvfb_auth",
    "check_project_address_comment_patterns",
    "check_project_document",
    "compiler_dir",
    "detect_crt_sources",
    "env_dir_path",
    "env_knob_errors",
    "env_knob_parsers",
    "expand_env_path",
    "find_root",
    "insecure_endpoint_message",
    "insecure_recompile_endpoint_message",
    "inventory_path_for",
    "is_key_safe_endpoint",
    "is_loopback_host",
    "llm_max_requests",
    "llm_max_tokens",
    "llm_timeout",
    "load_compile_cache_config",
    "load_config",
    "load_project_toml",
    "parse_address_comment_format",
    "parse_bool",
    "parse_env_bool",
    "parse_env_log_level",
    "pe_runner_name",
    "pe_runner_override",
    "profile_flags_style",
    "project_default_target",
    "project_endpoint_allowed",
    "project_toml_lock",
    "read_project_toml",
    "reference_binaries",
    "save_project_toml",
    "source_date_epoch",
    "target_module",
    "validate_http_url",
    "validate_llm_model",
    "validate_source_directories",
    "validate_target_name",
    "warn_env_dir",
    "worker_address_comments",
    "worker_jobs_limit",
    "worker_max_jobs",
]
