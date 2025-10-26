"""Apply beautifier results to the active Ghidra session."""

from __future__ import annotations

import logging
from typing import Iterable, Mapping

from .bridge_setup import BridgeManager
from .gpt_beautifier import BeautifierResult

LOG = logging.getLogger(__name__)


def _start_transaction(program, description: str):
    tx_id = program.startTransaction(description)
    return tx_id


def _end_transaction(program, tx_id, success: bool) -> None:
    program.endTransaction(tx_id, success)


def _source_type(bridge_manager: BridgeManager) -> object:
    symbol_module = bridge_manager.bridge.remote_import("ghidra.program.model.symbol")
    return symbol_module.SourceType.USER_DEFINED


def apply_function_name(function, new_name: str, bridge_manager: BridgeManager) -> None:
    if not new_name or function.getName() == new_name:
        return
    program = function.getProgram()
    tx_id = _start_transaction(program, f"Rename function to {new_name}")
    success = False
    try:
        function.setName(new_name, _source_type(bridge_manager))
        success = True
        LOG.info("Renamed function %s -> %s", function, new_name)
    except Exception:  # pragma: no cover - remote Java exceptions
        LOG.exception("Failed to rename function %s.", function)
        raise
    finally:
        _end_transaction(program, tx_id, success)


def _collect_variables(function) -> dict[str, object]:
    mapping: dict[str, object] = {}
    for param in function.getParameters():
        mapping[param.getName()] = param
    for local in function.getLocalVariables():
        mapping[local.getName()] = local
    return mapping


def apply_variable_renames(function, variables: Iterable[Mapping[str, str]], bridge_manager: BridgeManager) -> None:
    if not variables:
        return

    program = function.getProgram()
    tx_id = _start_transaction(program, "Rename variables")
    success = False
    try:
        available = _collect_variables(function)
        source_type = _source_type(bridge_manager)
        for spec in variables:
            old_name = spec.get("old_name")
            new_name = spec.get("new_name")
            if not old_name or not new_name:
                continue
            variable = available.get(old_name)
            if variable is None:
                LOG.debug("Variable %s not found in %s; skipping.", old_name, function.getName())
                continue
            if variable.getName() == new_name:
                continue
            variable.setName(new_name, source_type)
            if "purpose" in spec and spec["purpose"]:
                variable.setComment(spec["purpose"])
            LOG.info("Renamed variable %s -> %s in %s", old_name, new_name, function.getName())
        success = True
    except Exception:  # pragma: no cover
        LOG.exception("Failed to apply variable renames for %s.", function.getName())
        raise
    finally:
        _end_transaction(program, tx_id, success)


def apply_summary_comment(function, comment: str, bridge_manager: BridgeManager) -> None:
    if not comment:
        return
    program = function.getProgram()
    listing = program.getListing()
    entry = function.getEntryPoint()
    code_unit = bridge_manager.bridge.remote_import("ghidra.program.model.listing").CodeUnit

    tx_id = _start_transaction(program, "Update beautifier summary comment")
    success = False
    try:
        listing.setComment(entry, code_unit.PLATE_COMMENT, comment)
        success = True
        LOG.info("Updated summary comment for %s.", function.getName())
    except Exception:  # pragma: no cover
        LOG.exception("Failed to set summary comment for %s.", function.getName())
        raise
    finally:
        _end_transaction(program, tx_id, success)


def apply_beautifier_result(function, result: BeautifierResult, bridge_manager: BridgeManager) -> None:
    apply_function_name(function, result.new_function_name, bridge_manager)
    apply_variable_renames(function, result.variables, bridge_manager)
    apply_summary_comment(function, result.summary_comment, bridge_manager)
