package ghicpp.eh

import ghicpp.eh.gcc.cleanupLocalDestructors
import ghicpp.eh.msvc.msvcLocalDestructors
import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor

/**
 * The destructors the exception handling of [this] calls on the objects its functions build on their stacks:
 * MSVC's unwind funclets' ([msvcLocalDestructors]) and gcc's cleanup pads' ([cleanupLocalDestructors]).
 */
fun Program.localDestructors(monitor: TaskMonitor = TaskMonitor.DUMMY): Set<Function> =
    msvcLocalDestructors(monitor) + cleanupLocalDestructors(monitor)
