# ghidrakt

Kotlin for Ghidra. ghidrakt turns Ghidra's Java API into idiomatic Kotlin, lets one source tree
build against every Ghidra release from 10.4 to 12.3, and supplies the analyzer plumbing that every
plugin otherwise writes for itself: diagnostics, typed options, and headless program loading. It
depends on Ghidra and kotlinx.serialization only, and has no opinion about what you analyze.

## What you get

### Ghidra's API, as Kotlin

Addresses behave like numbers and ranges:

```kotlin
val next = addr + 4
val span = start..<end                 // an AddressRange; empty when end <= start, never swapped
val rest = body - (entry..<entry + 16) // AddressSet arithmetic
```

Structured data reads by field name:

```kotlin
val flags = data["attributes"]?.value as? Scalar
val isVirtual = data.flag("virtual")
```

P-code ops come typed, with their inputs named and their number checked against the op's definition:

```kotlin
when (val op = pcode.typed) {                           // a data class per opcode, grouped by interfaces
    is Op.Store -> op.pointer to op.value
    is Op.Offsetting -> op.evaluate { known[it] }       // base + offset: IntAdd, IntSub, PtrAdd, PtrSub
    is Op.Calling -> op.arguments                       // Call, CallInd
    else -> null
}
val loaded = varnode.definedBy<Op.Load>()?.pointer    // definition as? T; asOp<T>() is typed as? T
val stores = high.pcodeOps.asSequence().ops<Op.Store>() // and varnode.uses<T>() over its descendants
val callee = call.directCallee(program)                // an Op.Call's callee, through thunks
val (variable, k) = add.withConstant() ?: return null  // a commutative op's constant, on either side
```

Functions, symbols and data types:

```kotlin
program.functions.filter { it.isMethod }.map { it.orThunked }
program.functionAtOrCreate(addr)                       // disassembles first if nothing reached it
symbolTable.buildClassNamespaces(listOf("std", "vector"))
structure.lay(at = 8, dt, name = "vfptr", comment = null) // clears whatever overlaps first
```

Resources are scoped, so cleanup can't be forgotten:

```kotlin
program.runTransaction("Apply types") { … }           // rolls back if the block throws
DecompInterface().useWith(program) { it.decompileFunction(f, 30, monitor) }
```

### Reading memory without touching the listing

`Memory.kt` reads values out of a program the way the listing would show them, without laying
anything down. The data type does the decoding, so width, endianness, sign, and which address space
a pointer lands in all come from Ghidra. Every read returns `null` when a byte is not initialized
memory. Ghidra's own `PseudoData` would quietly read such a byte as zero.

```kotlin
val target: Address? = program.pointerAt(slot)
val count: Scalar? = program.valueAt(addr, DWordDataType.dataType)
val name: String? = program.cStringAt(addr, lengths = 1..255)
val header: Data? = program.dataAt(addr, headerStruct)   // field access as on listed data
val uleb: Scalar? = program.valueAt(addr, UnsignedLeb128DataType.dataType)
```

A `Dynamic` type such as a LEB128 or a string is read at the length it sizes itself to. Ghidra's
`getValue` would otherwise cut a LEB128 to one byte and decode no string at all.

For a table, a cursor reads forward through a cached window and stops cleanly at the end of memory:

```kotlin
val slots = program.cursorAt(vtable).run {
    generateSequence { nextPointer()?.takeIf { program.isCode(it) } }.toList()
}
val candidates = program.findPointers().filter { (_, to) -> program.isCode(to) }
```

`findPointers` walks every aligned word of the initialized data blocks and pairs it with the
address it holds. `addressTakers` and `isTakenByCode` find where an address is taken as a value
rather than called or jumped to, such as a constructor storing its vtable.

### Types that survive a re-import

Running an analysis twice over the same program normally forks every type it builds. Ghidra's
conflict handler finds the first run's `Foo` and files the new one as `Foo.conflict`, and every
later use points at the copy. `DtmRegistry` resolves types under one handler that prevents this. A
struct, union or enum from an earlier run is reset in place to what this run builds, and
`getOrRegister` adopts a type already at its path instead of building it again:

```kotlin
val registry = DtmRegistry(program.dataTypeManager)
val vtable = registry.getOrRegister<Structure>(category.at("Foo_vftable")) {
    StructureDataType(category, "Foo_vftable", 0, registry.dtm)
}
registry.registeredTypes   // what this run added or adopted, for cleanup or reporting
```

Ghidra's data type manager cannot tell which types a plugin made. Analysis, the loader's archives
and the demangler file types into the same categories. `registeredTypes` keeps that provenance, and
lookups still always go to the manager itself. `resolveLayout` resolves a struct while keeping the
layouts it points at as the manager has them, and copies field display formats onto the result.

### Stack frames as the compiler laid them

Debug formats and hand-written analyses usually give a local's place as an offset from the frame
pointer. Ghidra counts stack offsets from the stack pointer at function entry. `frameBias` is the
distance between the two for one function, read off its prologue:

```kotlin
val ghidraOffset = fpOffset - function.frameBias()   // 8(%ebp) in a cdecl function is Stack[0x4]
```

It finds the instruction that copies the stack pointer into the frame pointer and asks Ghidra's
stack-depth tracking where that happens. So it handles a `main` that realigns its stack before
pushing `%ebp`, and SPARC's `save`, whose frame pointer is the entry stack pointer itself. A function
without a frame pointer falls back to the calling convention's `baseStackParamOffset`.

`staleFrameShift` corrects the frame offsets that gcc 4.8 and later write when LRA is on. Those
offsets come from a frame layout computed before register allocation. The function finds the shift
that puts most of the given offsets on a frame-pointer displacement the code actually uses.

### One source tree, every Ghidra release

Ghidra's API shifts between releases: `DomainObject` gained the transaction API in 11.1, the
`ProgramLoader` builder replaced `AutoImporter` in 12.0, and `Settings`, `SourceFileManager`,
`MangledContext` and the importer options all changed in between. ghidrakt absorbs these
differences in versioned source sets, so the calling code reads the same on every release:

- `src/main/kotlin-since<v>` builds against Ghidra `<v>` and later.
- `src/main/kotlin-pre<v>` builds against anything older than `<v>`.

The build picks the sets for the Ghidra install it builds against. A versioned set holds two kinds
of file:

- **Shims in `ghidrakt.compat`.** An extension supplies a member an older release lacks
  (`Settings.isImmutableSettings`, `Program.sourceFileManager`), or a function that both sides
  define differently (`openProgramDb`). Callers write `import ghidrakt.compat.*`.
- **Backports in Ghidra's own packages,** such as `ghidra.app.util.importer.ProgramLoader` and
  `ghidra.program.model.listing.CommentType`. These stand in for a class an older release doesn't
  have.

On a current release, Ghidra's own member wins over a `kotlin-pre*` shim, so the
`import ghidrakt.compat.*` looks unused there. An IDE that optimises imports deletes it, and the
build breaks on the old releases. Mark a file that calls such a shim with `@file:UsesShims`. The
annotation keeps the import in use.

Some differences need no compile-time variance. `ghidrakt.compat` also has runtime probes, such as
`LOADS_AOUT`, which test for a class on the classpath. A probe must never name a class that a
`kotlin-pre*` set backports, or it finds the backport and answers true on every release.

### Diagnostics that reach the user

`DiagnosticSink` gives an analyzer one call for everything it wants to report. The terminals decide
where each event goes:

```kotlin
val sink = TeeSink(
    MessageLogSink(log, minLevel = Level.WARN, originator = NAME), // the analysis log
    BookmarkSink(program),                                        // a bookmark at each address
)
sink.warn("vtable-short", "slot 3 points outside code", address = slot)
sink.degradation("struct-unsized", degrades = cls.name)            // an artifact this run damaged
```

A degradation is an event that names what it damaged, so a run can be measured by how many it
produced. `WriterSink` writes to a file, and `DummySink` discards everything. In tests,
`CapturingSink` and `CountingSink` record what code reported, and `AnalysisProbe` lets a test read
what an analyzer reported on a program it never had a handle to.

### Options declared once

Ghidra makes you spell an option three times: to register it, to read it, and to write it. Its
analyzers use `Options`, while its importers and exporters use `List<Option>`, a different class.
An `OptionDescriptor` is one declaration that serves both:

```kotlin
class MyOptions : OptionContainer() {
    var fillArrays: Boolean by FILL_ARRAYS

    companion object {
        val FILL_ARRAYS = BoolOption("Fill arrays", "Type array members from loop stores.", true)
    }
}

options.register(FILL_ARRAYS)                       // Analyzer.registerOptions
val fill = program.analyzerOptions(NAME)[FILL_ARRAYS]
program[DONE_FLAG] = true                           // program info, in its own transaction
```

`EnumOption`, `DirectoryOption` (with a folder picker) and `SerializedOption` (any value, through
a string) cover the other kinds.

An option whose value is a structure needs a `CustomOption`, and Ghidra makes you write its
`readState` and `writeState` by hand. `GPropertiesFormat` is a kotlinx.serialization format for
`GProperties`, the store those methods receive, so a `@Serializable` class does the work:

```kotlin
@Serializable
data class Roots(val dirs: List<String> = emptyList(), val recursive: Boolean = true)

class RootsOption(var roots: Roots = Roots()) : CustomOption {
    override fun readState(state: GProperties) { roots = GPropertiesFormat.decode(state) }
    override fun writeState(state: GProperties) = GPropertiesFormat.encode(roots, state)
}
```

Primitives map to GProperties' own types, nested classes to nested GProperties, and lists and maps
to nested GProperties keyed by index or by key. A null is an absent key, and keys the class doesn't
name are ignored, so the class name Ghidra stores beside a custom option's state is skipped.

### Headless loading

```kotlin
withProgram(binary, compiler = "gcc") { program -> … } // released even if the block throws
loadPackedProgram(File("snapshot.gzf")).use { … }
```

The compiler spec is a hint, applied only when one of the file's own loaders offers it. The caller
is the consumer, so the program is released with it.

### Test fixtures

The `testFixtures` source set has `must…` assertions that read as sentences (`result mustBe 3`,
`list.mustBeEmpty()`), and `ForkTempDir`, which gives each Gradle test fork its own Ghidra temp
directory so parallel forks don't collide.

## Layout

| File                  | Holds                                                                    |
|-----------------------|--------------------------------------------------------------------------|
| `Addresses.kt`        | `Address`/`AddressSetView` operators, alignment, gaps                    |
| `Memory.kt`           | Typed reads, pointers and C strings from memory                          |
| `Listing.kt`          | `Data` field access, undefined ranges, laying data over code             |
| `DataTypes.kt`        | Conflict names, category paths, laying and stretching struct fields      |
| `DtmRegistry.kt`      | Resolving types into a DTM, and which of them a run registered           |
| `Functions.kt`        | Function iteration and lookup, thunks, injected parameters, storage      |
| `Symbols.kt`          | Qualified names, namespace paths, class namespaces                       |
| `Pcode.kt`            | P-code accessors, and the values propagated through a function's p-code  |
| `Footprint.kt`        | What a function does beyond keeping its own frame                        |
| `StackFrame.kt`       | Frame-pointer bias between a compiler's frame offsets and Ghidra's       |
| `Demangler.kt`        | A memoized GNU demangler and helpers over its results                    |
| `LoadedProgram.kt`    | Headless import and packed-database loading                              |
| `GhidraExtensions.kt` | Scoped resources: transactions, the decompiler, monitors                 |
| `KotlinExtensions.kt` | Ghidra-free collection, string and range helpers                         |
| `compat/`             | Version shims, `UsesShims`, runtime probes                               |
| `diagnose/`           | `DiagnosticSink` and its terminals, `AnalysisProbe`                      |
| `options/`            | `OptionDescriptor` and its kinds, `GPropertiesFormat`                    |

## Using it

ghidrakt is a Gradle project inside this repository and is not published. A Ghidra extension ships
it in its own `lib/`, the way `ghicpp` and `ghistabs` do here. The build expects
`GHIDRA_INSTALL_DIR` to point at the Ghidra install to build against, and it selects the versioned
source sets from that install's version.

Some defaults lean toward the project it came from. `loadProgram` hints the `gcc` compiler spec
unless told otherwise, and the demangler is the GNU one.
