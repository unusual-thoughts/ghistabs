package ghicpp.eh

import ghidra.program.model.listing.Function
import ghidra.program.model.listing.Program
import ghidra.util.task.TaskMonitor

/**
 * The destructors the exception handling of [this] calls on the objects its functions build on their stacks:
 * MSVC's unwind funclets' ([msvcLocalDestructors]) and gcc's SJLJ cleanup pads' ([sjljLocalDestructors]).
 */
fun Program.localDestructors(monitor: TaskMonitor = TaskMonitor.DUMMY): Set<Function> =
    msvcLocalDestructors(monitor) + sjljLocalDestructors(monitor)
