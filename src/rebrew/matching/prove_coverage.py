"""Detect feasible symbolic memory addresses omitted by angr's concretization strategies."""

from typing import Any


def track_address_coverage(state: Any, incomplete: list[str]) -> None:
    """Record the first memory access whose selected addresses omit a feasible value."""
    import angr

    def check(current: Any) -> None:
        """Append the first omission found; does nothing once one is recorded."""
        event = current.inspect.attrs
        selected = event.address_concretization_result
        if incomplete or selected is None:
            return
        address = event.address_concretization_expr
        # The strategy has selected addresses but memory has not yet constrained the pointer.
        if current.solver.satisfiable(extra_constraints=tuple(address != va for va in selected)):
            incomplete.append(
                f"address concretization omitted possible {event.address_concretization_action} targets"
            )

    state.inspect.b("address_concretization", when=angr.BP_AFTER, action=check)
