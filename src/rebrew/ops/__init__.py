"""The worker for external callers of Rebrew operations.

The backend names each call ``rebrew.<op>`` with a JSON request and reads a
JSON reply (contract: the backend's ``internal/engines/rebrew`` package and its
generated ``contracts/dispatch/rebrew.schema.json`` in the backend repository;
this repository generates the same schema at
``tests/fixtures/dispatch/rebrew.schema.json``).  One dispatcher serves two
transports:

``rebrew ops call <op>`` reads the request on stdin and writes the reply on
stdout.  A refusal writes ``{"error", "detail", "status"}`` on stdout and exits
2 (``EXIT_ERROR``).

``rebrew ops serve --port N`` answers ``POST /<op>`` with the request as the
body and the same JSON reply. A refusal uses its HTTP ``status``. Every
routed request requires ``Authorization: Bearer $REBREW_OPS_TOKEN``: the
bearer gate (401, throttled 429) runs before the 404/405 outcome, with only
the Host check (403) ahead of it, so an anonymous caller sees 401 on a
probe, an op and an unknown path alike. At most ``--concurrency`` calls run
at once. An excess call gets 503 with ``Retry-After``.

Binaries are referenced, never carried in a request.  A stored binary is
either a filestore key resolved under ``--filestore`` (the backend's local
filestore directory) or a presigned HTTPS ``url`` downloaded into
``<workspace>/.scratch``; exactly one of the two is set, and the bytes must
hash to the request's ``sha256``.  An analysed binary is the ``project_dir`` of
its rebrew project; a request ``sha256`` selects the target whose binary has
that hash.  ``analyse`` creates a project-scoped directory under ``<workspace>/projects`` and
``report`` writes its relative ``output_dir`` under ``--workspace``.

Project paths (``project_dir``, ``snapshots``) must be absolute.  With a
workspace configured they must resolve, symlinks followed, inside it; ``serve``
always has one, so over HTTP no project path leaves the workspace.  Source and
output paths inside a project are project-relative and may not leave it.

Ops whose rebrew command prints its report instead of returning it run that
command as a child process in the project (:func:`run_rebrew`).  Ops that
compile refuse, while a remote compile backend is configured, a source whose
project headers cannot ship to it (:func:`remote_header_refusal`).

Retained request engines use :class:`RetainedFile`, :class:`WorkerConfig`
and :func:`retained_target_snapshot`, whose refusals are :class:`OpsError`
(also exported by :mod:`rebrew.errors`). The analysis runner uses
:func:`target_name` to derive the target key from an uploaded file's display
name. See ``docs/PYTHON_API.md``.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
lazy import contextlib
lazy import json
lazy import logging
lazy import os
lazy import re
lazy import signal
lazy import sys
lazy import time as time
lazy from collections.abc import Callable, Mapping
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.ops.core import ANALYSE_TIMEOUT_SECONDS as ANALYSE_TIMEOUT_SECONDS
from rebrew.ops.core import COMMAND_TIMEOUT_SECONDS as COMMAND_TIMEOUT_SECONDS
from rebrew.ops.core import DEFAULT_CONCURRENCY as DEFAULT_CONCURRENCY
from rebrew.ops.core import DEFAULT_MAX_DOWNLOAD_BYTES as DEFAULT_MAX_DOWNLOAD_BYTES
from rebrew.ops.core import DEFAULT_WORKER_MAX_JOBS as DEFAULT_WORKER_MAX_JOBS
from rebrew.ops.core import IMPORT_TIMEOUT_SECONDS as IMPORT_TIMEOUT_SECONDS
from rebrew.ops.core import IN_PROCESS_TIMEOUT_SECONDS as IN_PROCESS_TIMEOUT_SECONDS
from rebrew.ops.core import MAX_CONCURRENCY as MAX_CONCURRENCY
from rebrew.ops.core import MAX_DOWNLOAD_BYTES as MAX_DOWNLOAD_BYTES
from rebrew.ops.core import SEARCH_TIMEOUT_SECONDS as SEARCH_TIMEOUT_SECONDS
from rebrew.ops.core import WorkerConfig as WorkerConfig
from rebrew.ops.handlers_analysis import analyse as analyse
from rebrew.ops.handlers_analysis import analyze as analyze
from rebrew.ops.handlers_analysis import binary_function_digests as binary_function_digests
from rebrew.ops.handlers_analysis import binary_operand_locations as binary_operand_locations
from rebrew.ops.handlers_analysis import call_references as call_references
from rebrew.ops.handlers_analysis import check_cflags as check_cflags
from rebrew.ops.handlers_analysis import control_flow_graph as control_flow_graph
from rebrew.ops.handlers_analysis import crypto_scan as crypto_scan
from rebrew.ops.handlers_analysis import decompile as decompile
from rebrew.ops.handlers_analysis import describe as describe
from rebrew.ops.handlers_analysis import disassemble as disassemble
from rebrew.ops.handlers_analysis import disassemble_bytes as disassemble_bytes
from rebrew.ops.handlers_analysis import fingerprint as fingerprint
from rebrew.ops.handlers_analysis import identify_compiler as identify_compiler
from rebrew.ops.handlers_analysis import identify_library as identify_library
from rebrew.ops.handlers_analysis import import_archive as import_archive
from rebrew.ops.handlers_analysis import import_project as import_project
from rebrew.ops.handlers_analysis import imports as imports
from rebrew.ops.handlers_analysis import instruction_listing as instruction_listing
from rebrew.ops.handlers_analysis import library_functions as library_functions
from rebrew.ops.handlers_analysis import metadata_carry as metadata_carry
from rebrew.ops.handlers_analysis import metadata_describe as metadata_describe
from rebrew.ops.handlers_analysis import metadata_diff as metadata_diff
from rebrew.ops.handlers_analysis import pe_info as pe_info
from rebrew.ops.handlers_analysis import project_targets as project_targets
from rebrew.ops.handlers_analysis import release as release
from rebrew.ops.handlers_analysis import rename_identifier as rename_identifier
from rebrew.ops.handlers_analysis import report as report
from rebrew.ops.handlers_analysis import security_scan as security_scan
from rebrew.ops.handlers_analysis import splat_parse as splat_parse
from rebrew.ops.handlers_analysis import strings as strings
from rebrew.ops.handlers_analysis import structs as structs
from rebrew.ops.handlers_analysis import vocabulary as vocabulary
from rebrew.ops.handlers_analysis import xrefs as xrefs
from rebrew.ops.handlers_project import apply_candidate as apply_candidate
from rebrew.ops.handlers_project import build as build
from rebrew.ops.handlers_project import coverage_report as coverage_report
from rebrew.ops.handlers_project import data_list as data_list
from rebrew.ops.handlers_project import data_set as data_set
from rebrew.ops.handlers_project import decompile_snapshot as decompile_snapshot
from rebrew.ops.handlers_project import flag_search as flag_search
from rebrew.ops.handlers_project import reference_flirt as reference_flirt
from rebrew.ops.handlers_project import retained_source_operation as retained_source_operation
from rebrew.ops.handlers_project import security_scan_snapshot as security_scan_snapshot
from rebrew.ops.handlers_project import skeleton as skeleton
from rebrew.ops.handlers_project import verify_function as verify_function
from rebrew.ops.handlers_project import verify_target as verify_target
from rebrew.ops.requests import AddressRequest as AddressRequest
from rebrew.ops.requests import AnalyseRequest as AnalyseRequest
from rebrew.ops.requests import ApplyCandidateRequest as ApplyCandidateRequest
from rebrew.ops.requests import BinaryFile as BinaryFile
from rebrew.ops.requests import BuildRequest as BuildRequest
from rebrew.ops.requests import CheckCflagsRequest as CheckCflagsRequest
from rebrew.ops.requests import CoverageReportRequest as CoverageReportRequest
from rebrew.ops.requests import DataListRequest as DataListRequest
from rebrew.ops.requests import DataSetRequest as DataSetRequest
from rebrew.ops.requests import DecompileRequest as DecompileRequest
from rebrew.ops.requests import DecompileSnapshotRequest as DecompileSnapshotRequest
from rebrew.ops.requests import DisassembleBytesRequest as DisassembleBytesRequest
from rebrew.ops.requests import DisassembleRequest as DisassembleRequest
from rebrew.ops.requests import FileSetRequest as FileSetRequest
from rebrew.ops.requests import FlagSearchRequest as FlagSearchRequest
from rebrew.ops.requests import FunctionDigestsRequest as FunctionDigestsRequest
from rebrew.ops.requests import IdentifyLibraryRequest as IdentifyLibraryRequest
from rebrew.ops.requests import ImportArchiveRequest as ImportArchiveRequest
from rebrew.ops.requests import ImportRequest as ImportRequest
from rebrew.ops.requests import MetadataCarryRequest as MetadataCarryRequest
from rebrew.ops.requests import MetadataDiffRequest as MetadataDiffRequest
from rebrew.ops.requests import OperandLocationsRequest as OperandLocationsRequest
from rebrew.ops.requests import ProjectRequest as ProjectRequest
from rebrew.ops.requests import ReferenceFlirtRequest as ReferenceFlirtRequest
from rebrew.ops.requests import ReleaseRequest as ReleaseRequest
from rebrew.ops.requests import RenameIdentifierRequest as RenameIdentifierRequest
from rebrew.ops.requests import ReportRequest as ReportRequest
from rebrew.ops.requests import SecurityScanRequest as SecurityScanRequest
from rebrew.ops.requests import SecuritySnapshotRequest as SecuritySnapshotRequest
from rebrew.ops.requests import SizedAddressRequest as SizedAddressRequest
from rebrew.ops.requests import SkeletonRequest as SkeletonRequest
from rebrew.ops.requests import SnapshotMutationRequest as SnapshotMutationRequest
from rebrew.ops.requests import SplatRequest as SplatRequest
from rebrew.ops.requests import StoredFile as StoredFile
from rebrew.ops.requests import StructsRequest as StructsRequest
from rebrew.ops.requests import VerifyRequest as VerifyRequest
from rebrew.ops.requests import VerifyTargetRequest as VerifyTargetRequest
from rebrew.ops.requests import VocabularyRequest as VocabularyRequest
from rebrew.ops.requests import XrefsRequest as XrefsRequest
from rebrew.ops.supervise import (
    COMPILE_CEILINGS,
    FLIRT_CEILINGS,
    IMPORT_ARCHIVE_CEILINGS,
    RENAME_CEILINGS,
    SKELETON_CEILINGS,
    Ceilings,
    Commands,
    LocalCompilers,
)
lazy from rebrew import __version__, telemetry
lazy from rebrew.call_progress import ProgressPipe as ProgressPipe
lazy from rebrew.cli import EXIT_ERROR, console, error_exit, stdin_is_tty
lazy from rebrew.compiler.compile import RemoteCompiles, counting_remote_compiles
lazy from rebrew.errors import EXITS as EXITS
lazy from rebrew.errors import RebrewError as RebrewError
lazy from rebrew.formats.binary_loader import UnsupportedBinaryFormat
lazy from rebrew.metadata.bindings import BindingConflictError as BindingConflictError
lazy from rebrew.ops.compile_refusals import follow_candidate_name as follow_candidate_name
lazy from rebrew.ops.compile_refusals import (
    refuse_compiler_not_offered as refuse_compiler_not_offered,
)
lazy from rebrew.ops.compile_refusals import remote_header_refusal as remote_header_refusal
lazy from rebrew.ops.compile_refusals import retained_compile_refusal as retained_compile_refusal
lazy from rebrew.ops.core import ANALYSIS_CAPTURE_FAILED as ANALYSIS_CAPTURE_FAILED
lazy from rebrew.ops.core import ANALYSIS_REPORT_PATH as ANALYSIS_REPORT_PATH
lazy from rebrew.ops.core import AUTO_DECOMPILER as AUTO_DECOMPILER
lazy from rebrew.ops.core import BINDING_CONFLICT_DETAIL as BINDING_CONFLICT_DETAIL
lazy from rebrew.ops.core import BUSY_RETRY_AFTER_SECONDS as BUSY_RETRY_AFTER_SECONDS
lazy from rebrew.ops.core import CALL_SCANS_MAX_BYTES as CALL_SCANS_MAX_BYTES
lazy from rebrew.ops.core import CALL_SCANS_MAX_ENTRIES as CALL_SCANS_MAX_ENTRIES
lazy from rebrew.ops.core import CALLER_GONE as CALLER_GONE
lazy from rebrew.ops.core import CANCEL_POLL_SECONDS as CANCEL_POLL_SECONDS
lazy from rebrew.ops.core import CANCELLATION_VAR as CANCELLATION_VAR
lazy from rebrew.ops.core import CANDIDATE_ADDRESS_COMMENT as CANDIDATE_ADDRESS_COMMENT
lazy from rebrew.ops.core import CANDIDATE_NAME_TAKEN as CANDIDATE_NAME_TAKEN
lazy from rebrew.ops.core import CANDIDATE_NOT_ONE_FUNCTION as CANDIDATE_NOT_ONE_FUNCTION
lazy from rebrew.ops.core import CFLAGS_MAX_CHARS as CFLAGS_MAX_CHARS
lazy from rebrew.ops.core import CHILD_REPORT_SECONDS as CHILD_REPORT_SECONDS
lazy from rebrew.ops.core import COMPILE_NOT_RUN as COMPILE_NOT_RUN
lazy from rebrew.ops.core import COMPILER_NOT_OFFERED as COMPILER_NOT_OFFERED
lazy from rebrew.ops.core import COMPILING_OPS as COMPILING_OPS
lazy from rebrew.ops.core import COVERAGE_INPUT_UNVERIFIED as COVERAGE_INPUT_UNVERIFIED
lazy from rebrew.ops.core import CROSS_ORIGIN as CROSS_ORIGIN
lazy from rebrew.ops.core import DATA_FIELD_OPTIONS as DATA_FIELD_OPTIONS
lazy from rebrew.ops.core import DATA_MARKERS as DATA_MARKERS
lazy from rebrew.ops.core import DEADLINE_EXCEEDED as DEADLINE_EXCEEDED
lazy from rebrew.ops.core import DECOMPILER_BACKENDS as DECOMPILER_BACKENDS
lazy from rebrew.ops.core import DECOMPILER_NOT_OFFERED as DECOMPILER_NOT_OFFERED
lazy from rebrew.ops.core import DECOMPILER_UNREACHABLE as DECOMPILER_UNREACHABLE
lazy from rebrew.ops.core import DECOMPME_CONTEXT_CHANGED as DECOMPME_CONTEXT_CHANGED
lazy from rebrew.ops.core import DETAIL_MAX_CHARS as DETAIL_MAX_CHARS
lazy from rebrew.ops.core import DIGEST_ALGORITHM as DIGEST_ALGORITHM
lazy from rebrew.ops.core import DIGEST_MAX_FUNCTION_BYTES as DIGEST_MAX_FUNCTION_BYTES
lazy from rebrew.ops.core import DIGEST_MAX_FUNCTIONS as DIGEST_MAX_FUNCTIONS
lazy from rebrew.ops.core import DISASM_FORMATS as DISASM_FORMATS
lazy from rebrew.ops.core import DISASSEMBLE_MAX_BYTES as DISASSEMBLE_MAX_BYTES
lazy from rebrew.ops.core import DISPATCH_PROBLEMS as DISPATCH_PROBLEMS
lazy from rebrew.ops.core import DISPATCH_PROGRESS_FD_ENV as DISPATCH_PROGRESS_FD_ENV
lazy from rebrew.ops.core import DISPATCH_SCHEMA_SHA256 as DISPATCH_SCHEMA_SHA256
lazy from rebrew.ops.core import DNS_RESOLUTION_LIMIT as DNS_RESOLUTION_LIMIT
lazy from rebrew.ops.core import DNS_SLOTS as DNS_SLOTS
lazy from rebrew.ops.core import DNS_TIMEOUT_SECONDS as DNS_TIMEOUT_SECONDS
lazy from rebrew.ops.core import DOWNLOAD_CHUNK_BYTES as DOWNLOAD_CHUNK_BYTES
lazy from rebrew.ops.core import DOWNLOAD_TIMEOUT_SECONDS as DOWNLOAD_TIMEOUT_SECONDS
lazy from rebrew.ops.core import ENGINE_ERROR as ENGINE_ERROR
lazy from rebrew.ops.core import ENGINE_STATE_DIRS as ENGINE_STATE_DIRS
lazy from rebrew.ops.core import FAILED_STEP_VAR as FAILED_STEP_VAR
lazy from rebrew.ops.core import FINAL_RECOMPILE_REFUSALS as FINAL_RECOMPILE_REFUSALS
lazy from rebrew.ops.core import FLAG_SEARCH_TIERS as FLAG_SEARCH_TIERS
lazy from rebrew.ops.core import FLIRT_FORMATS as FLIRT_FORMATS
lazy from rebrew.ops.core import HOST_NOT_ALLOWED as HOST_NOT_ALLOWED
lazy from rebrew.ops.core import IMPORT_TABLE_UNREADABLE as IMPORT_TABLE_UNREADABLE
lazy from rebrew.ops.core import INT64_MAX as INT64_MAX
lazy from rebrew.ops.core import INT64_MIN as INT64_MIN
lazy from rebrew.ops.core import INTAKE_TIMEOUT_SECONDS as INTAKE_TIMEOUT_SECONDS
lazy from rebrew.ops.core import INVALID_PROJECT_CONFIG as INVALID_PROJECT_CONFIG
lazy from rebrew.ops.core import INVALID_REQUEST as INVALID_REQUEST
lazy from rebrew.ops.core import LATENCY_BUCKETS_MS as LATENCY_BUCKETS_MS
lazy from rebrew.ops.core import MALFORMED_SIGNATURES as MALFORMED_SIGNATURES
lazy from rebrew.ops.core import MAX_CONNECTIONS as MAX_CONNECTIONS
lazy from rebrew.ops.core import MAX_READSET_BYTES as MAX_READSET_BYTES
lazy from rebrew.ops.core import MAX_READSET_FILE_BYTES as MAX_READSET_FILE_BYTES
lazy from rebrew.ops.core import MAX_READSET_FILES as MAX_READSET_FILES
lazy from rebrew.ops.core import MAX_REPLY_BYTES as MAX_REPLY_BYTES
lazy from rebrew.ops.core import MAX_REPORT_BYTES as MAX_REPORT_BYTES
lazy from rebrew.ops.core import MAX_REPORT_FILES as MAX_REPORT_FILES
lazy from rebrew.ops.core import MAX_REQUEST_BYTES as MAX_REQUEST_BYTES
lazy from rebrew.ops.core import MAX_SKIPPED_RECORD_KEYS as MAX_SKIPPED_RECORD_KEYS
lazy from rebrew.ops.core import METHOD_NOT_ALLOWED as METHOD_NOT_ALLOWED
lazy from rebrew.ops.core import NASM_ARCH as NASM_ARCH
lazy from rebrew.ops.core import NO_DECOMPILATION as NO_DECOMPILATION
lazy from rebrew.ops.core import NOT_ACCEPTABLE as NOT_ACCEPTABLE
lazy from rebrew.ops.core import OP_PROBLEMS as OP_PROBLEMS
lazy from rebrew.ops.core import OPERAND_MAX_FUNCTION_BYTES as OPERAND_MAX_FUNCTION_BYTES
lazy from rebrew.ops.core import OPERAND_MAX_FUNCTIONS as OPERAND_MAX_FUNCTIONS
lazy from rebrew.ops.core import OPERAND_MAX_INDEX as OPERAND_MAX_INDEX
lazy from rebrew.ops.core import OPERAND_MAX_LOCATIONS as OPERAND_MAX_LOCATIONS
lazy from rebrew.ops.core import PROBLEMS as PROBLEMS
lazy from rebrew.ops.core import PROGRESS_MEDIA_TYPE as PROGRESS_MEDIA_TYPE
lazy from rebrew.ops.core import PROGRESS_VAR as PROGRESS_VAR
lazy from rebrew.ops.core import PROJECT_IMPORT_REFUSED as PROJECT_IMPORT_REFUSED
lazy from rebrew.ops.core import READSET_TOO_LARGE as READSET_TOO_LARGE
lazy from rebrew.ops.core import REMOTE_HEADERS as REMOTE_HEADERS
lazy from rebrew.ops.core import RENAME_KINDS as RENAME_KINDS
lazy from rebrew.ops.core import REPLY_HEADERS_VAR as REPLY_HEADERS_VAR
lazy from rebrew.ops.core import REPORT_OUTPUT_INVALID as REPORT_OUTPUT_INVALID
lazy from rebrew.ops.core import REQUEST_IDS as REQUEST_IDS
lazy from rebrew.ops.core import REQUEST_LOCAL as REQUEST_LOCAL
lazy from rebrew.ops.core import SCRATCH_DIR as SCRATCH_DIR
lazy from rebrew.ops.core import SHA256_RE as SHA256_RE
lazy from rebrew.ops.core import SKIPPED_RECORD_OPS as SKIPPED_RECORD_OPS
lazy from rebrew.ops.core import SLOW_REQUEST_MS as SLOW_REQUEST_MS
lazy from rebrew.ops.core import SOCKET_TIMEOUT_SECONDS as SOCKET_TIMEOUT_SECONDS
lazy from rebrew.ops.core import SOURCE_REFUSED as SOURCE_REFUSED
lazy from rebrew.ops.core import SPLAT_ANCHOR as SPLAT_ANCHOR
lazy from rebrew.ops.core import SPLAT_MAX_CONFIG_BYTES as SPLAT_MAX_CONFIG_BYTES
lazy from rebrew.ops.core import TARGET_UNSAFE as TARGET_UNSAFE
lazy from rebrew.ops.core import TIMEOUT_HEADER as TIMEOUT_HEADER
lazy from rebrew.ops.core import TOKEN_ENV as TOKEN_ENV
lazy from rebrew.ops.core import TOOLCHAIN_REJECTED as TOOLCHAIN_REJECTED
lazy from rebrew.ops.core import UNAUTHORIZED as UNAUTHORIZED
lazy from rebrew.ops.core import UNKNOWN_OP as UNKNOWN_OP
lazy from rebrew.ops.core import UNSUPPORTED_BINARY_FORMAT as UNSUPPORTED_BINARY_FORMAT
lazy from rebrew.ops.core import VARIANT_MAX_GENERATIONS as VARIANT_MAX_GENERATIONS
lazy from rebrew.ops.core import VARIANT_MAX_POPULATION as VARIANT_MAX_POPULATION
lazy from rebrew.ops.core import WORKER_BUSY as WORKER_BUSY
lazy from rebrew.ops.core import XREFS_MAX_KINDS as XREFS_MAX_KINDS
lazy from rebrew.ops.core import CallScans as CallScans
lazy from rebrew.ops.core import Cancellation as Cancellation
lazy from rebrew.ops.core import CorrelatedFormatter as CorrelatedFormatter
lazy from rebrew.ops.core import OpsError as OpsError
lazy from rebrew.ops.core import address_comment_refused as address_comment_refused
lazy from rebrew.ops.core import apply_project_cflags as apply_project_cflags
lazy from rebrew.ops.core import attach_server_log_handler as attach_server_log_handler
lazy from rebrew.ops.core import attested_registry_digest as attested_registry_digest
lazy from rebrew.ops.core import binding_conflict as binding_conflict
lazy from rebrew.ops.core import bounded as bounded
lazy from rebrew.ops.core import bounded_lines as bounded_lines
lazy from rebrew.ops.core import capture_failed as capture_failed
lazy from rebrew.ops.core import check_cancelled as check_cancelled
lazy from rebrew.ops.core import check_manifest_size as check_manifest_size
lazy from rebrew.ops.core import checked_cflags as checked_cflags
lazy from rebrew.ops.core import communicate as communicate
lazy from rebrew.ops.core import declared_reply as declared_reply
lazy from rebrew.ops.core import engine_decompilers as engine_decompilers
lazy from rebrew.ops.core import error_body as error_body
lazy from rebrew.ops.core import escape_log_text as escape_log_text
lazy from rebrew.ops.core import existing_dir as existing_dir
lazy from rebrew.ops.core import failure_detail as failure_detail
lazy from rebrew.ops.core import final_recompile_refusal as final_recompile_refusal
lazy from rebrew.ops.core import ghidra_outage as ghidra_outage
lazy from rebrew.ops.core import has_lone_surrogate as has_lone_surrogate
lazy from rebrew.ops.core import import_refused as import_refused
lazy from rebrew.ops.core import invalid_project_config as invalid_project_config
lazy from rebrew.ops.core import invalid_request as invalid_request
lazy from rebrew.ops.core import next_request_id as next_request_id
lazy from rebrew.ops.core import not_run_detail as not_run_detail
lazy from rebrew.ops.core import not_run_reason as not_run_reason
lazy from rebrew.ops.core import ops_binding as ops_binding
lazy from rebrew.ops.core import parse_request as parse_request
lazy from rebrew.ops.core import progress_frame as progress_frame
lazy from rebrew.ops.core import readset_limit as readset_limit
lazy from rebrew.ops.core import refuse_unoffered_decompiler as refuse_unoffered_decompiler
lazy from rebrew.ops.core import refusing_disagreeing_records as refusing_disagreeing_records
lazy from rebrew.ops.core import report_output_invalid as report_output_invalid
lazy from rebrew.ops.core import request_id as request_id
lazy from rebrew.ops.core import run_rebrew as run_rebrew
lazy from rebrew.ops.core import run_rebrew_child as run_rebrew_child
lazy from rebrew.ops.core import stamp_request as stamp_request
lazy from rebrew.ops.core import step as step
lazy from rebrew.ops.core import toolchain_rejected as toolchain_rejected
lazy from rebrew.ops.core import trace_id as trace_id
lazy from rebrew.ops.core import (
    verified_coverage_inputs_required as verified_coverage_inputs_required,
)
lazy from rebrew.ops.core import withheld as withheld
lazy from rebrew.ops.core import without_host_paths as without_host_paths
lazy from rebrew.ops.handlers_analysis import MAX_IDENTIFIER_RENAMES as MAX_IDENTIFIER_RENAMES
lazy from rebrew.ops.handlers_analysis import capstone_for as capstone_for
lazy from rebrew.ops.handlers_analysis import capture_fresh_analysis as capture_fresh_analysis
lazy from rebrew.ops.handlers_analysis import capture_project as capture_project
lazy from rebrew.ops.handlers_analysis import fresh_sqlite_metadata as fresh_sqlite_metadata
lazy from rebrew.ops.handlers_analysis import project_report as project_report
lazy from rebrew.ops.handlers_analysis import run_intake as run_intake
lazy from rebrew.ops.handlers_analysis import target_name as target_name
lazy from rebrew.ops.handlers_project import CANDIDATE_MAX_BYTES as CANDIDATE_MAX_BYTES
lazy from rebrew.ops.handlers_project import verify_candidate as verify_candidate
lazy from rebrew.ops.http import OpsHandler as OpsHandler
lazy from rebrew.ops.http import OpsServer as OpsServer
lazy from rebrew.ops.http import ProgressStream as ProgressStream
lazy from rebrew.ops.http import accepts_progress as accepts_progress
lazy from rebrew.ops.http import allowed_hosts_for as allowed_hosts_for
lazy from rebrew.ops.requests import CoverageInput as CoverageInput
lazy from rebrew.ops.requests import CoverageInputEntry as CoverageInputEntry
lazy from rebrew.ops.requests import CoverageVerification as CoverageVerification
lazy from rebrew.ops.requests import Extent as Extent
lazy from rebrew.ops.requests import IdentifierRename as IdentifierRename
lazy from rebrew.ops.requests import OperandFunction as OperandFunction
lazy from rebrew.ops.requests import RetainedFile as RetainedFile
lazy from rebrew.ops.requests import TargetRequest as TargetRequest
lazy from rebrew.ops.staging import address_va as address_va
lazy from rebrew.ops.staging import binary_file as binary_file
lazy from rebrew.ops.staging import check_download_host as check_download_host
lazy from rebrew.ops.staging import checked_coverage_input as checked_coverage_input
lazy from rebrew.ops.staging import confined_dir as confined_dir
lazy from rebrew.ops.staging import confined_snapshot_config as confined_snapshot_config
lazy from rebrew.ops.staging import download_file as download_file
lazy from rebrew.ops.staging import inside_dir as inside_dir
lazy from rebrew.ops.staging import project_config as project_config
lazy from rebrew.ops.staging import project_file as project_file
lazy from rebrew.ops.staging import project_root as project_root
lazy from rebrew.ops.staging import retained_metadata_backend as retained_metadata_backend
lazy from rebrew.ops.staging import retained_target_snapshot as retained_target_snapshot
lazy from rebrew.ops.staging import scratch_tempdir as scratch_tempdir
lazy from rebrew.ops.staging import sha256_hex as sha256_hex
lazy from rebrew.ops.staging import stage_retained_binary as stage_retained_binary
lazy from rebrew.ops.staging import stage_retained_files as stage_retained_files
lazy from rebrew.ops.staging import stage_retained_snapshot as stage_retained_snapshot
lazy from rebrew.ops.staging import stored_file as stored_file
lazy from rebrew.ops.staging import target_config as target_config
lazy from rebrew.ops.staging import target_options as target_options
lazy from rebrew.utils import counted, exit_for_signal, fold_host

logger = logging.getLogger(__name__)

_ALLOWED_HOST_RE = re.compile(r"[a-z0-9][a-z0-9.-]*(?::[0-9]{1,5})?")


@dataclass(frozen=True)
class Op:
    """One wire op: its request type, the function that answers it, and its deadline.

    ``timeout_seconds`` and ``interruptible`` are published per op in the
    dispatch schema.  Once ``timeout_seconds`` pass, the call answers 504
    ``deadline-exceeded`` at the next point rebrew can stop it: its child
    command is killed (checked every ``CANCEL_POLL_SECONDS``), and no further
    download chunk, retained file or checked step starts.  An
    ``interruptible`` op's long work is all such points, so it outlives its
    deadline only by the in-process step already running.  An op with
    ``ceilings`` runs in a supervised child (:mod:`rebrew.ops.supervise`) that
    the worker kills at the deadline and the kernel stops at its CPU and
    address-space ceilings.  Any other op works in the worker process, which
    nothing stops: ``timeout_seconds`` is how long a caller waits for it.
    ``commands`` and ``local_compilers`` are the processes one call runs beside
    its child (:data:`Commands`, :data:`LocalCompilers`); a test holds them to the
    handler's code.
    """

    request: type
    run: Callable[[WorkerConfig, Any], Mapping[str, Any]]
    timeout_seconds: int
    interruptible: bool = False
    ceilings: Ceilings | None = None
    commands: Commands = "none"
    local_compilers: LocalCompilers = "none"


#: Every op of the backend's rebrew contract, by wire name.
OPS: dict[str, Op] = {
    "rebrew.disassemble": Op(DisassembleRequest, disassemble, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.disassemble_bytes": Op(
        DisassembleBytesRequest, disassemble_bytes, IN_PROCESS_TIMEOUT_SECONDS
    ),
    "rebrew.instruction_listing": Op(
        SizedAddressRequest, instruction_listing, IN_PROCESS_TIMEOUT_SECONDS
    ),
    "rebrew.control_flow_graph": Op(
        SizedAddressRequest, control_flow_graph, IN_PROCESS_TIMEOUT_SECONDS
    ),
    "rebrew.xrefs": Op(XrefsRequest, xrefs, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.call_references": Op(ProjectRequest, call_references, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.describe": Op(AddressRequest, describe, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.decompile": Op(DecompileRequest, decompile, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.decompile_snapshot": Op(
        DecompileSnapshotRequest, decompile_snapshot, IN_PROCESS_TIMEOUT_SECONDS
    ),
    "rebrew.identify_library": Op(
        IdentifyLibraryRequest,
        identify_library,
        IN_PROCESS_TIMEOUT_SECONDS,
        ceilings=FLIRT_CEILINGS,
    ),
    "rebrew.structs": Op(StructsRequest, structs, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.binary_operand_locations": Op(
        OperandLocationsRequest, binary_operand_locations, IN_PROCESS_TIMEOUT_SECONDS
    ),
    "rebrew.binary_function_digests": Op(
        FunctionDigestsRequest, binary_function_digests, IN_PROCESS_TIMEOUT_SECONDS
    ),
    "rebrew.imports": Op(BinaryFile, imports, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.strings": Op(BinaryFile, strings, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.fingerprint": Op(BinaryFile, fingerprint, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.analyze": Op(BinaryFile, analyze, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.crypto_scan": Op(BinaryFile, crypto_scan, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.pe_info": Op(BinaryFile, pe_info, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.identify_compiler": Op(BinaryFile, identify_compiler, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.library_functions": Op(StoredFile, library_functions, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.splat_parse": Op(SplatRequest, splat_parse, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.report": Op(ReportRequest, report, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.security_scan": Op(SecurityScanRequest, security_scan, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.security_scan_snapshot": Op(
        SecuritySnapshotRequest, security_scan_snapshot, IN_PROCESS_TIMEOUT_SECONDS
    ),
    "rebrew.analyse": Op(AnalyseRequest, analyse, ANALYSE_TIMEOUT_SECONDS, interruptible=True),
    "rebrew.import-project": Op(ImportRequest, import_project, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.import_archive": Op(
        ImportArchiveRequest,
        import_archive,
        IMPORT_TIMEOUT_SECONDS,
        interruptible=True,
        ceilings=IMPORT_ARCHIVE_CEILINGS,
    ),
    "rebrew.project_targets": Op(FileSetRequest, project_targets, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.metadata_carry": Op(MetadataCarryRequest, metadata_carry, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.metadata_describe": Op(FileSetRequest, metadata_describe, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.metadata_diff": Op(MetadataDiffRequest, metadata_diff, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.reference_flirt": Op(
        ReferenceFlirtRequest,
        reference_flirt,
        COMMAND_TIMEOUT_SECONDS,
        interruptible=True,
        ceilings=FLIRT_CEILINGS,
        commands="one",
    ),
    "rebrew.verify_function": Op(
        VerifyRequest,
        verify_function,
        IN_PROCESS_TIMEOUT_SECONDS,
        ceilings=COMPILE_CEILINGS,
        commands="one",
        local_compilers="one",
    ),
    "rebrew.apply_candidate": Op(
        ApplyCandidateRequest,
        apply_candidate,
        COMMAND_TIMEOUT_SECONDS,
        interruptible=True,
        ceilings=COMPILE_CEILINGS,
        commands="one",
        local_compilers="one",
    ),
    "rebrew.verify_target": Op(
        VerifyTargetRequest,
        verify_target,
        SEARCH_TIMEOUT_SECONDS,
        interruptible=True,
        ceilings=COMPILE_CEILINGS,
        commands="one",
        local_compilers="per_job",
    ),
    "rebrew.build": Op(
        BuildRequest,
        build,
        SEARCH_TIMEOUT_SECONDS,
        interruptible=True,
        ceilings=COMPILE_CEILINGS,
        commands="one",
        local_compilers="per_job",
    ),
    "rebrew.skeleton": Op(
        SkeletonRequest, skeleton, IN_PROCESS_TIMEOUT_SECONDS, ceilings=SKELETON_CEILINGS
    ),
    "rebrew.coverage_report": Op(
        CoverageReportRequest, coverage_report, IN_PROCESS_TIMEOUT_SECONDS
    ),
    "rebrew.flag_search": Op(
        FlagSearchRequest,
        flag_search,
        SEARCH_TIMEOUT_SECONDS,
        interruptible=True,
        ceilings=COMPILE_CEILINGS,
        commands="one",
        local_compilers="per_job",
    ),
    "rebrew.data_list": Op(DataListRequest, data_list, COMMAND_TIMEOUT_SECONDS, interruptible=True),
    "rebrew.data_set": Op(DataSetRequest, data_set, COMMAND_TIMEOUT_SECONDS, interruptible=True),
    "rebrew.vocabulary": Op(VocabularyRequest, vocabulary, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.release": Op(ReleaseRequest, release, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.check_cflags": Op(CheckCflagsRequest, check_cflags, IN_PROCESS_TIMEOUT_SECONDS),
    "rebrew.rename_identifier": Op(
        RenameIdentifierRequest,
        rename_identifier,
        IN_PROCESS_TIMEOUT_SECONDS,
        ceilings=RENAME_CEILINGS,
    ),
    "rebrew.retained_source_operation": Op(
        SnapshotMutationRequest,
        retained_source_operation,
        SEARCH_TIMEOUT_SECONDS,
        interruptible=True,
        ceilings=COMPILE_CEILINGS,
        commands="one",
        local_compilers="per_job",
    ),
}


def _answer(config: WorkerConfig, name: str, body: bytes) -> Mapping[str, Any]:
    op = OPS.get(name)
    if op is None:
        raise OpsError(f"unknown op: {bounded(name)}", code=UNKNOWN_OP, status=404)
    cancellation = CANCELLATION_VAR.get()
    token = None
    if cancellation is None:
        cancellation = Cancellation()
        token = CANCELLATION_VAR.set(cancellation)
    cancellation.limit(
        ops_binding("time", time).monotonic() + op.timeout_seconds,
        f"{name} outlived its {op.timeout_seconds} s deadline",
    )
    steps = FAILED_STEP_VAR.set([])
    try:
        return _run_op(config, name, op, body)
    finally:
        FAILED_STEP_VAR.reset(steps)
        if token is not None:
            CANCELLATION_VAR.reset(token)


#: ``remote_compile`` when the ledger cannot be read: compiles may have run, and zero
#: totals read as none billed, so one unsettled call sends the op to reconciliation.
_UNREADABLE_LEDGER_TOTALS = {"count": 0, "billed_undelivered": 0, "unsettled": 1, "wait_ms": 0}


def _closed_ledger_totals(remote: RemoteCompiles, name: str) -> dict[str, int]:
    """*remote*'s totals, or :data:`_UNREADABLE_LEDGER_TOTALS` when its ledger cannot be read."""
    try:
        return remote.close()
    except OSError, ValueError:  # ValueError: a non-ASCII byte in the ledger
        logger.exception("%s: its remote compile ledger could not be read", name)
        return dict(_UNREADABLE_LEDGER_TOTALS)


def _counting_remote_compiles(
    config: WorkerConfig, name: str, op: Op, request: Any
) -> dict[str, Any]:
    """Run a compiling op and add its recompile calls: ``remote_compile {count, billed_undelivered, unsettled, wait_ms}``.

    ``count`` is the compiles recompile billed and gave the op a verdict on (an object
    or the compiler's rejection), ``billed_undelivered`` the compiles it billed whose
    verdict the op did not get (a failed object download, ``billed_not_delivered``,
    ``retained_output_unavailable``, ``artifact_expired``), ``unsettled`` the calls
    that may have been billed with no answer to settle it; a call is in at most one
    of the three.  ``wait_ms`` is the wall time spent waiting on recompile, refused
    and retried calls included.  All cover the op's child commands, which append to
    the same ledger.  A refusal after a recompile call carries them too
    (``OpsError.remote_compile``): a candidate the compiler rejected is refused, and
    recompile billed it.
    """
    from rebrew.compiler.temp_dirs import remove_temp_dir, writable_temp_dir

    directory = writable_temp_dir("rebrew-remote-compiles-")
    totals: dict[str, int] | None = None
    try:
        ledger = directory / "ledger"
        ledger.touch()
        with counting_remote_compiles(RemoteCompiles(ledger, request.attribution)) as remote:
            try:
                reply = dict(run_parsed(config, name, op, request))
            except OpsError as exc:
                exc.remote_compile = totals = _closed_ledger_totals(remote, name)
                raise
            except Exception as exc:  # the compiles ran: any reply fault keeps their totals
                refusal = OpsError(f"{name} produced a reply that is not JSON")
                refusal.remote_compile = totals = _closed_ledger_totals(remote, name)
                raise refusal from exc
            reply["remote_compile"] = totals = _closed_ledger_totals(remote, name)
        return reply
    finally:
        try:
            remove_temp_dir(directory)
        except OSError as exc:
            if totals is None:
                raise
            refusal = OpsError(f"{name} failed: its remote compile ledger could not be removed")
            refusal.remote_compile = totals
            raise refusal from exc


def _has_lone_surrogate(value: Any) -> bool:
    """Whether *value* carries a lone surrogate (U+D800-U+DFFF) in any string.

    ``json.loads`` accepts ``"\\ud800"`` escapes and hands back a str no
    UTF-8 encoder accepts: downstream ``.encode("utf-8")`` size checks,
    ``msgspec.json.encode`` replies, and atomic TOML writes all raise
    ``UnicodeEncodeError`` deep inside an op instead of a 400 at the door.
    """
    # Iterative: a body nested past the recursion limit (refused by
    # parse_request below, not here) must not blow the stack in the guard.
    # Per string, delegate to has_lone_surrogate (C utf-8 scan) instead of a
    # per-character Python loop: requests/replies with many strings pay one
    # Python comparison per character otherwise.
    stack: list[Any] = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if has_lone_surrogate(item):
                return True
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            # Tuples ride along in handler answers (json turns them into
            # arrays), so a surrogate there is just as unencodable.
            stack.extend(item)
    return False


def _run_op(config: WorkerConfig, name: str, op: Op, body: bytes) -> Mapping[str, Any]:
    if len(body) > MAX_REQUEST_BYTES:
        detail = f"request exceeds {MAX_REQUEST_BYTES} bytes"
        raise OpsError(detail, code=INVALID_REQUEST, status=413)
    try:
        from rebrew.ops.named_snapshot import unique_json_object

        raw = json.loads(body, object_pairs_hook=unique_json_object)
    except ValueError:
        raise invalid_request("request is not JSON") from None
    except RecursionError:
        # The caller's malformed body, not an engine fault: a 400 like any other.
        raise invalid_request("request JSON is nested too deeply") from None
    if _has_lone_surrogate(raw):
        raise invalid_request("request JSON carries a lone surrogate")
    try:
        request: Any = parse_request(op.request, raw)
    except RecursionError:
        raise invalid_request("request JSON is nested too deeply") from None
    if name in COMPILING_OPS:
        return _counting_remote_compiles(config, name, op, request)
    return run_parsed(config, name, op, request)


def _undeclared_skipped_records(name: str, skipped: set[tuple[str, int]]) -> None:
    """Fail under strict replies, or warn, when an op outside :data:`SKIPPED_RECORD_OPS` skipped."""
    from rebrew.config import STRICT_REPLIES_ENV, parse_env_bool

    keys = _skipped_records(skipped)["keys"]
    strict = os.environ.get(STRICT_REPLIES_ENV, "")
    if parse_env_bool(STRICT_REPLIES_ENV, strict, default=False):
        raise ValueError(f"{name}: skipped records outside SKIPPED_RECORD_OPS: {', '.join(keys)}")
    logger.warning(
        "%s %s skipped records outside SKIPPED_RECORD_OPS (%s) trace_id=%s",
        request_id(),
        name,
        ", ".join(keys),
        trace_id(),
    )


def answer_unsupervised(
    config: WorkerConfig,
    name: str,
    run: Callable[[WorkerConfig, Any], Mapping[str, Any]],
    request: Any,
) -> Mapping[str, Any]:
    """:func:`run_parsed` of op *name* with *run* as its function, here and without ceilings.

    A supervised child answers its call with it (:mod:`rebrew.ops.supervise`).
    """
    return run_parsed(config, name, replace(OPS[name], run=run, ceilings=None), request)


def run_parsed(config: WorkerConfig, name: str, op: Op, request: Any) -> Mapping[str, Any]:
    """*op*'s reply to *request*, as its declared reply when :mod:`rebrew.ops.replies` declares one.

    An op with ``ceilings`` answers from a supervised child (:mod:`rebrew.ops.supervise`),
    which runs this function for it without them.
    """
    if op.ceilings is not None:
        from rebrew.ops.supervise import run_supervised

        return run_supervised(
            config, name, op.run, op.ceilings, op.commands, request, answer_unsupervised
        )
    from rebrew.config import worker_address_comments, worker_max_jobs
    from rebrew.errors import WorkerAddressCommentPatternError
    from rebrew.metadata.bindings import binding_conflicts
    from rebrew.metadata.sqlite import reading
    from rebrew.ops.replies import DECLARED

    with (
        binding_conflicts() as skipped,
        reading(),
        worker_address_comments(),
        worker_max_jobs(config.max_jobs),
    ):
        try:
            reply = op.run(config, request)
        except OpsError:
            raise
        except WorkerAddressCommentPatternError as exc:
            raise invalid_request(str(exc)) from None
        except typer.Exit as exc:
            from rebrew.cli import TOOLCHAIN_REJECTED_KIND, CommandExit

            if isinstance(exc, CommandExit) and exc.kind == TOOLCHAIN_REJECTED_KIND:
                roots = [path for path in (config.workspace, config.filestore) if path is not None]
                raise toolchain_rejected(exc.message, roots) from None
            raise OpsError(f"rebrew refused {name} (exit {exc.exit_code})") from None
        except UnsupportedBinaryFormat as exc:
            raise OpsError(str(exc), code=UNSUPPORTED_BINARY_FORMAT, status=422) from None
        except Exception as exc:  # the engine is a trust boundary: log it, answer it sanitized
            logger.exception("%s %s failed trace_id=%s", request_id(), name, trace_id())
            raise OpsError(failure_detail(config, name, exc)) from None
        except EXITS:
            raise
        except BaseException:  # a native panic (pyo3) escapes ``except Exception``
            logger.exception("%s %s failed trace_id=%s", request_id(), name, trace_id())
            raise OpsError(f"{name} failed: the engine raised an unexpected error") from None
        if skipped:
            if name in SKIPPED_RECORD_OPS:
                reply = {**reply, "skipped_records": _skipped_records(skipped)}
            else:
                _undeclared_skipped_records(name, skipped)
    return declared_reply(name, reply) if name in DECLARED else reply


def _skipped_records(skipped: set[tuple[str, int]]) -> dict[str, Any]:
    """The reply member naming the records a read skipped, by key, at most
    :data:`MAX_SKIPPED_RECORD_KEYS` of them."""
    keys = sorted(f"{module}.0x{va:08x}" for module, va in skipped)
    return {
        "count": len(keys),
        "keys": keys[:MAX_SKIPPED_RECORD_KEYS],
        "truncated": len(keys) > MAX_SKIPPED_RECORD_KEYS,
    }


#: Headers the HTTP transport adds to the reply of the call in flight
#: (``Retry-After`` of a refusal that names one); unset on the exec transport.


def dispatch(config: WorkerConfig, name: str, body: bytes) -> tuple[int, bytes]:
    """Answer one call: ``(200, reply)`` or ``(status, refusal)``."""
    from rebrew.ops.replies import reply_schema_error

    status, code = 500, ENGINE_ERROR
    remote_compile: dict[str, int] | None = None
    file: str | None = None
    line: int | None = None
    try:
        answer = _answer(config, name, body)
        if name in COMPILING_OPS:
            remote_compile = answer["remote_compile"]
        if _has_lone_surrogate(answer):
            # A non-UTF-8 disk name (surrogateescape) becomes a ``\udcXX``
            # escape the msgspec client rejects; fail as 500 here, where the
            # log names the op, not as a client decode error.
            raise ValueError("answer carries a lone surrogate")
        reply = json.dumps(answer, allow_nan=False).encode("utf-8")
    except OpsError as exc:
        headers = REPLY_HEADERS_VAR.get()
        if exc.retry_after is not None and headers is not None:
            headers["Retry-After"] = str(exc.retry_after)
        # A 5xx refusal is a server failure with no exception attached (a
        # download timeout, a dead child command); log it, since the fixed
        # detail is all the operator has. 4xx diagnoses are in the wire body.
        if exc.status >= 500:
            logger.exception(
                "%s %s refused (%d) trace_id=%s", request_id(), name, exc.status, trace_id()
            )
        status, code, detail = exc.status, exc.code, str(exc)
        remote_compile, file, line = exc.remote_compile, exc.file, exc.line
    except RecursionError:
        logger.error(  # ruff: ignore[logging-error-instead-of-exception] - JSON nesting adds a note for each level.
            "%s %s reply exceeded JSON nesting limits trace_id=%s", request_id(), name, trace_id()
        )
        detail = f"{name} produced a reply outside its schema"
    except TypeError, ValueError:
        logger.exception(
            "%s %s produced a reply that is not JSON trace_id=%s", request_id(), name, trace_id()
        )
        detail = f"{name} produced a reply that is not JSON"
    else:
        if len(reply) > MAX_REPLY_BYTES:
            logger.error(
                "%s %s produced a reply over %d bytes trace_id=%s",
                request_id(),
                name,
                MAX_REPLY_BYTES,
                trace_id(),
            )
            detail = f"reply exceeds {MAX_REPLY_BYTES} bytes"
        elif violation := reply_schema_error(name, reply):
            logger.error(
                "%s %s produced a reply outside its schema (%s) trace_id=%s",
                request_id(),
                name,
                violation,
                trace_id(),
            )
            detail = f"{name} produced a reply outside its schema"
        else:
            return 200, reply
    return status, error_body(code, detail, status, remote_compile, op=name, file=file, line=line)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

app = typer.Typer(
    help="Serve Rebrew operations over stdin/stdout or HTTP.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew ops call rebrew.fingerprint --filestore /srv/files\n\n"
        "  rebrew ops serve --port 8790 --workspace /srv/work\n\n"
        "serve needs REBREW_OPS_TOKEN. Backend setup: the rebrew repo's docs/CLI.md."
    ),
)


def _exit_on_signal(signum: int, _frame: Any) -> None:
    """Unwind the running call with the shell's exit status for *signum* (128 + signal).

    Held while a child command is starting (:func:`rebrew.utils.exit_for_signal`).
    """
    exit_for_signal(128 + signum)


_FILESTORE_HELP = "The backend's local filestore directory; request file keys resolve under it"
_WORKSPACE_HELP = (
    "Directory for analysis projects, report output_dir and url downloads;"
    " project paths must lie inside"
)
_MAX_DOWNLOAD_HELP = "Largest binary in bytes a request url may name"
_MAX_JOBS_HELP = (
    "Most parallel jobs and concurrent remote compiles one call may use;"
    " a project asking for more gets this many"
)


@app.command(
    "call",
    epilog="[bold]Examples:[/bold]\n\n"
    "  rebrew ops call rebrew.pe_info --filestore /srv/files  # JSON on stdin",
)
def call_command(
    op: str = typer.Argument(..., help="Wire op name, such as rebrew.disassemble"),
    filestore: Path | None = typer.Option(
        None, "--filestore", envvar="REBREW_OPS_FILESTORE", help=_FILESTORE_HELP
    ),
    workspace: Path | None = typer.Option(
        None, "--workspace", envvar="REBREW_OPS_WORKSPACE", help=_WORKSPACE_HELP
    ),
    max_download_bytes: int = typer.Option(
        DEFAULT_MAX_DOWNLOAD_BYTES,
        "--max-download",
        envvar="REBREW_OPS_MAX_DOWNLOAD",
        min=1,
        max=MAX_DOWNLOAD_BYTES,
        help=_MAX_DOWNLOAD_HELP,
    ),
    max_jobs: int = typer.Option(
        DEFAULT_WORKER_MAX_JOBS,
        "--max-jobs",
        envvar="REBREW_OPS_MAX_JOBS",
        min=1,
        max=MAX_CONCURRENCY,
        help=_MAX_JOBS_HELP,
    ),
) -> None:
    """Answer one op: the JSON request on stdin, the reply on stdout.

    A refusal prints {"error","detail","status"} on stdout and exits 2.
    """
    if stdin_is_tty():
        error_exit(
            "No operation request on stdin",
            kind="usage",
            hint="Pipe in or redirect a JSON request document.",
        )
    config = WorkerConfig(
        existing_dir(filestore, "--filestore"),
        existing_dir(workspace, "--workspace"),
        max_download_bytes,
        max_jobs,
    )
    body = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    # read(MAX+1) lets dispatch answer over-limit input 413, as HTTP does;
    # truncating would make it a 400 "not JSON".
    # A caller cancels with SIGTERM to this process's group. Child commands run
    # in their own sessions, so the call unwinds: the child's process tree is
    # stopped and the retained snapshot removed.
    sigterm = getattr(signal, "SIGTERM", None)
    previous = signal.signal(sigterm, _exit_on_signal) if sigterm is not None else None
    progress = PROGRESS_VAR.set(_descriptor_progress())
    try:
        # stdout carries only the reply; anything rebrew prints goes to stderr.
        with contextlib.redirect_stdout(sys.stderr):
            status, reply = dispatch(config, op, body)
    finally:
        PROGRESS_VAR.reset(progress)
        if sigterm is not None:
            signal.signal(sigterm, previous)
    sys.stdout.buffer.write(reply + b"\n")
    sys.stdout.flush()
    if status != 200:
        raise typer.Exit(EXIT_ERROR)


def _descriptor_progress() -> Callable[[int, int], None] | None:
    """The progress sink :data:`DISPATCH_PROGRESS_FD_ENV` names for ``ops call``, or ``None`` when it is unset."""
    value = os.environ.get(DISPATCH_PROGRESS_FD_ENV)
    if value is None:
        return None
    try:
        # Strict decimal, like the cfg-effective validator: bare int()
        # reads "1_0"/non-ASCII digits as a descriptor nobody named.
        from rebrew.utils import parse_decimal_int

        fd = parse_decimal_int(value)
        os.fstat(fd)
    except ValueError, OverflowError, OSError:
        error_exit(f"{DISPATCH_PROGRESS_FD_ENV} must name an open file descriptor, got {value!r}")
    writing = [True]

    def write(done: int, total: int) -> None:
        if not writing[0]:
            return
        try:
            os.write(fd, progress_frame(done, total))
        except OSError:
            # The caller stopped reading; its reply still goes to stdout.
            writing[0] = False

    return write


#: Seconds ``serve`` waits, once stopped, for the calls in flight to answer.
SERVE_DRAIN_SECONDS = 30.0


@app.command(
    "serve",
    epilog="[bold]Examples:[/bold]\n\n"
    "  rebrew ops serve --port 0 --workspace /srv/work --filestore /srv/files",
)
def serve_command(
    port: int = typer.Option(..., "--port", help="TCP port; 0 picks a free one", min=0, max=65535),
    host: str = typer.Option("127.0.0.1", "--host", help="Address to bind (loopback by default)"),
    filestore: Path | None = typer.Option(
        None, "--filestore", envvar="REBREW_OPS_FILESTORE", help=_FILESTORE_HELP
    ),
    workspace: Path | None = typer.Option(
        None, "--workspace", envvar="REBREW_OPS_WORKSPACE", help=_WORKSPACE_HELP + " (required)"
    ),
    max_download_bytes: int = typer.Option(
        DEFAULT_MAX_DOWNLOAD_BYTES,
        "--max-download",
        envvar="REBREW_OPS_MAX_DOWNLOAD",
        min=1,
        max=MAX_DOWNLOAD_BYTES,
        help=_MAX_DOWNLOAD_HELP,
    ),
    max_jobs: int = typer.Option(
        DEFAULT_WORKER_MAX_JOBS,
        "--max-jobs",
        envvar="REBREW_OPS_MAX_JOBS",
        min=1,
        max=MAX_CONCURRENCY,
        help=_MAX_JOBS_HELP,
    ),
    concurrency: int = typer.Option(
        DEFAULT_CONCURRENCY,
        "--concurrency",
        envvar="REBREW_OPS_CONCURRENCY",
        min=1,
        max=MAX_CONCURRENCY,
        help="Calls answered at once; the next is refused 503 with Retry-After",
    ),
    allowed_hosts: str = typer.Option(
        "",
        "--allowed-hosts",
        envvar="REBREW_OPS_ALLOWED_HOSTS",
        help="Comma-separated exact additional HTTP Host authorities, including ports",
    ),
) -> None:
    """Serve POST /<op> over HTTP until interrupted.

    Operation, health and metrics requests require the configured bearer
    token. The required --workspace confines all project paths in requests.
    REBREW_OTLP_ENDPOINT must be https, or http to loopback; plain http to
    another host needs REBREW_OTLP_ALLOW_HTTP=1 and is warned once at start.
    """
    token = os.environ.get(TOKEN_ENV, "").strip()
    if not token:
        error_exit(f"{TOKEN_ENV} is not set; serve answers only bearer-authenticated calls")
    # Single owner of the token rule (length, variety, characters) in
    # ``config.env`` so ``rebrew cfg effective`` reports what serve refuses.
    from rebrew.config import check_env_ops_token

    try:
        check_env_ops_token(token)
    except ValueError as exc:
        error_exit(str(exc))
    if workspace is None:
        error_exit("serve needs --workspace (or REBREW_OPS_WORKSPACE) to confine project paths")
    # The worker's call_references cache: made with the server, released when it stops.
    call_scans = CallScans(CALL_SCANS_MAX_ENTRIES, CALL_SCANS_MAX_BYTES)
    config = WorkerConfig(
        existing_dir(filestore, "--filestore"),
        existing_dir(workspace, "--workspace"),
        max_download_bytes,
        max_jobs,
        call_scans=call_scans,
    )
    from rebrew.ops import supervise

    try:
        # Before anything else here can start this process's fork server without the preload.
        supervise.start()
        supervise.check_local_compile_ceiling()
        supervise.check_container_runtime_conflict()
    except OpsError as exc:
        error_exit(str(exc))
    hosts = frozenset(fold_host(item.strip()) for item in allowed_hosts.split(",") if item.strip())
    if any(not _ALLOWED_HOST_RE.fullmatch(item) for item in hosts):
        error_exit("--allowed-hosts must contain exact DNS names and optional ports")
    try:
        stop_telemetry = telemetry.configure_from_env("relumea-rebrew", __version__)
    except ValueError as exc:
        error_exit(str(exc))
    try:
        server = ops_binding("OpsServer", OpsServer)(
            (host, port), config, token, concurrency, hosts
        )
    except BaseException:
        # A failed bind must not leave the exporter thread running in a process
        # that continues serving some other caller.
        stop_telemetry()
        raise
    if host not in ("127.0.0.1", "localhost", "::1"):
        console.print(
            "Other machines can reach this address. Every request needs the bearer token."
        )
    # Callers read the port from this line.
    console.print(f"serving rebrew ops on http://{host}:{server.server_port}")

    def stop(_signum: int, _frame: Any) -> None:
        server.request_stop()

    # Windows never delivers SIGTERM; Ctrl+C raises KeyboardInterrupt, which
    # serve_forever propagates as shutdown. climb.py's getattr guard avoids
    # AttributeError at startup where SIGTERM is missing.
    sigterm = getattr(signal, "SIGTERM", None)
    previous = signal.signal(sigterm, stop) if sigterm is not None else None
    try:
        restore_log = attach_server_log_handler()
    except BaseException:
        # Same rule as the failed bind above: the listener and the exporter
        # thread were acquired before the log attach, so this exit path must
        # release both instead of leaving a bound socket and a live exporter
        # in a process that continues serving some other caller.
        server.server_close()
        stop_telemetry()
        if sigterm is not None:
            signal.signal(sigterm, previous)
        raise
    try:
        server.serve_forever()
    finally:
        server.server_close()
        # Report calls still in flight when the drain bound ran out (closed
        # mid-answer by the exiting process); nothing else reports them.
        if (left := server.drain(SERVE_DRAIN_SECONDS)) > 0:
            logger.warning(
                "ops serve stopped with %s still in flight after %.0fs drain",
                counted(left, "call"),
                SERVE_DRAIN_SECONDS,
            )
        _stats = telemetry.export_stats()
        if _stats["dropped"] or _stats["failed"]:
            logger.warning(
                "ops serve stopped with %s dropped and %d failed to export",
                counted(_stats["dropped"], "trace span"),
                _stats["failed"],
            )
        call_scans.clear()
        restore_log()
        stop_telemetry()
        if sigterm is not None:
            signal.signal(sigterm, previous)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_cli

    run_cli(app)


if __name__ == "__main__":
    main_entry()
