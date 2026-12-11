"""The suite's typer command cache reuses a build until the app registers something new."""

from __future__ import annotations

import threading

import typer
from typer.testing import CliRunner
from typer_command_cache import _cached_command


def test_a_build_is_reused_until_a_command_is_added() -> None:
    app = typer.Typer()

    @app.command()
    def first() -> None:
        typer.echo("first ran")

    built = _cached_command(app)
    assert _cached_command(app) is built

    @app.command()
    def second() -> None:
        typer.echo("second ran")

    rebuilt = _cached_command(app)
    assert rebuilt is not built
    assert CliRunner().invoke(app, ["second"]).output == "second ran\n"


def test_a_subcommand_added_to_a_group_rebuilds_the_parent() -> None:
    app = typer.Typer()
    group = typer.Typer()
    app.add_typer(group, name="group")

    @group.command()
    def one() -> None:
        typer.echo("one")

    built = _cached_command(app)

    @group.command()
    def two() -> None:
        typer.echo("two")

    assert _cached_command(app) is not built
    assert CliRunner().invoke(app, ["group", "two"]).output == "two\n"


def test_concurrent_cache_lookups_share_one_build() -> None:
    """Worker threads racing a cold cache must publish one Click command."""
    from thread_util import join_all

    app = typer.Typer()

    @app.command()
    def only() -> None:
        typer.echo("only")

    barrier = threading.Barrier(8)
    results: list[object] = []
    lock = threading.Lock()
    errors: list[BaseException] = []

    def _worker() -> None:
        try:
            barrier.wait(timeout=30)
            command = _cached_command(app)
            with lock:
                results.append(command)
        except BaseException as exc:
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=_worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    join_all(threads)
    assert errors == []
    assert len(results) == 8
    assert all(command is results[0] for command in results)
