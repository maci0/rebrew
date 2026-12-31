"""Serve one Gust compiler action on standard input and output."""

lazy import os
lazy import sys
lazy import tempfile
lazy from pathlib import Path

lazy from rebrew.compiler.gust import (
    MAX_FRAME,
    PROJECT_ROOT,
    decode_frame,
    frame,
    output_record,
    profile_supported,
    project_include_dirs,
    read_regular,
    validate_action,
)
lazy from rebrew.compiler.toolchain import TOOLCHAINS, ToolchainError, run_toolchain
lazy from rebrew.compiler.unshare import UnshareError, recorded_image_id
lazy from rebrew.config import ConfigError


def main() -> None:
    """Run a preinstalled toolchain in unshare or return a local decision."""
    response = frame({"decision": "local"})
    try:
        action = decode_frame(sys.stdin.buffer.readline(MAX_FRAME + 1))
        inputs, headers = validate_action(action)
        spec = TOOLCHAINS.get(action["profile"])
        image = action["image"]
        if (
            spec is not None
            and spec.image is not None
            and profile_supported(spec)
            and recorded_image_id(spec.image) == image
        ):
            # This entry point serves one job. Disable session attachment and
            # external container commands, including export on a cache race.
            os.environ.pop("REBREW_UNSHARE_SESSIONS", None)
            os.environ.pop("SOURCE_DATE_EPOCH", None)
            os.environ["REBREW_CONTAINER_RUNTIME"] = "/bin/false"
            os.environ["REBREW_RUNNER"] = action["runner"]
            if "source_date_epoch" in action:
                os.environ["SOURCE_DATE_EPOCH"] = action["source_date_epoch"]
            with tempfile.TemporaryDirectory(prefix="rebrew-gust-") as directory:
                root = Path(directory)
                workdir = root / "work"
                workdir.mkdir()
                mounts: list[tuple[str, str]] = []
                if action["version"] == 2:
                    project = root / "project"
                    project.mkdir()
                    for name in project_include_dirs(action["argv"], inputs):
                        (project / name).mkdir(parents=True, exist_ok=True)
                    for name, data in headers.items():
                        dest = project / name
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_bytes(data)
                    mounts.append((str(project), PROJECT_ROOT))
                for name, data in inputs.items():
                    (workdir / name).write_bytes(data)
                result = run_toolchain(
                    spec,
                    action["argv"],
                    workdir=workdir,
                    timeout=action["timeout_ms"] / 1000,
                    image_id=image,
                    execution_backend="unshare",
                    mounts=mounts,
                )
                if result.image_id == image:
                    outputs = {}
                    total = 0
                    for name in action["outputs"]:
                        try:
                            data = read_regular(workdir / name)
                            total += len(data)
                            if total > MAX_FRAME * 3 // 4:
                                raise ValueError("oversize compiled outputs")
                            outputs[name] = output_record(data)
                        except FileNotFoundError:
                            # A failed batch may still leave usable objects.
                            continue
                    response = frame(
                        {
                            "decision": "compiled",
                            "image": result.image_id,
                            "exit_code": result.returncode,
                            "stdout": result.stdout,
                            "stderr": result.stderr,
                            "outputs": outputs,
                        }
                    )
    except (
        ConfigError,
        ToolchainError,
        UnshareError,
        OSError,
        TypeError,
        ValueError,
        RecursionError,
    ):
        pass
    sys.stdout.buffer.write(response)
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
