"""Helper utilities for interacting with Ghidra's decompiler over ghidra_bridge."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Iterator, Optional

from .bridge_setup import BridgeManager

LOG = logging.getLogger(__name__)


def _normalize_address(program, address: str | int) -> int:
    """Return an integer offset for a string/int address."""
    if isinstance(address, str):
        address = int(address, 16 if address.startswith("0x") else 10)
    address_space = program.getAddressFactory().getDefaultAddressSpace()
    ghidra_address = address_space.getAddress(address)
    return int(ghidra_address.getOffset())


def iter_functions(
    bridge_manager: BridgeManager,
    start: Optional[str | int] = None,
    limit: Optional[int] = None,
) -> Iterator:
    """Yield functions in the current program starting at `start`, limited by `limit`."""
    program = bridge_manager.ensure_program()
    function_manager = program.getFunctionManager()
    functions = function_manager.getFunctions(True)

    start_offset = None if start is None else _normalize_address(program, start)

    yielded = 0
    while functions.hasNext():
        function = functions.next()
        if start_offset is not None:
            current_offset = int(function.getEntryPoint().getOffset())
            if current_offset < start_offset:
                continue
        yield function
        yielded += 1
        if limit is not None and yielded >= limit:
            break


@dataclass
class DecompilerFacade:
    """Wrapper around Ghidra's `DecompInterface` for convenient Python usage."""

    bridge_manager: BridgeManager

    def __post_init__(self) -> None:
        self._bridge = self.bridge_manager.bridge
        self._remote = self.bridge_manager.remote_main
        self._program = self.bridge_manager.ensure_program()

        decompiler_module = self._bridge.remote_import("ghidra.app.decompiler")
        task_module = self._bridge.remote_import("ghidra.util.task")

        self._interface = decompiler_module.DecompInterface()
        self._monitor = task_module.ConsoleTaskMonitor()

        if not self._interface.openProgram(self._program):
            raise RuntimeError("Failed to open program with DecompInterface.")
        self._interface.setSimplificationStyle("decompile")
        LOG.debug("Decompiler interface initialized.")

    def decompile(self, function) -> Optional[str]:
        """Return C source for `function`, or `None` if decompilation fails."""
        results = self._interface.decompileFunction(function, 30, self._monitor)
        status_getter = getattr(results, "getDecompilationStatus", None)
        status = status_getter() if callable(status_getter) else None
        completed = results.decompileCompleted() if hasattr(results, "decompileCompleted") else True
        if not completed:
            message_getter = getattr(results, "getDecompileMessage", None)
            message = message_getter() if callable(message_getter) else status
            LOG.warning("Decompilation failed for %s: %s", function.getName(), message)
            return None
        high_func = results.getHighFunction()
        if high_func is None:
            LOG.warning("High function is unavailable for %s", function.getName())
            return None
        c_code = results.getDecompiledFunction().getC()
        LOG.debug("Decompiled %s (%d chars).", function.getName(), len(c_code))
        return c_code

    def close(self) -> None:
        try:
            self._interface.dispose()
        except Exception:  # pragma: no cover - remote errors come from Java
            LOG.exception("Error while disposing DecompInterface.")

    def __enter__(self) -> "DecompilerFacade":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
