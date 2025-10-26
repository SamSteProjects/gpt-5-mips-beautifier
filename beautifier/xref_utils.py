"""Helpers for working with cross-references in the current Ghidra program."""

from __future__ import annotations

from typing import List, Optional

from .bridge_setup import BridgeManager


def get_calling_functions(
    bridge_manager: BridgeManager,
    function,
    *,
    max_callers: Optional[int] = None,
) -> List:
    """Return functions that contain call references to ``function``."""

    program = bridge_manager.ensure_program()
    reference_manager = program.getReferenceManager()
    function_manager = program.getFunctionManager()

    references = reference_manager.getReferencesTo(function.getEntryPoint())

    callers: List = []
    seen_offsets: set[int] = set()

    while references.hasNext():
        reference = references.next()
        reference_type = reference.getReferenceType()
        if reference_type is None or not reference_type.isCall():
            continue
        from_address = reference.getFromAddress()
        caller = function_manager.getFunctionContaining(from_address)
        if caller is None:
            continue
        entry = caller.getEntryPoint()
        offset = int(entry.getOffset())
        if offset in seen_offsets:
            continue
        seen_offsets.add(offset)
        callers.append(caller)
        if max_callers is not None and len(callers) >= max_callers:
            break
    return callers

