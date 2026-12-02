# ghidrakt

The kernel library under both extensions. It holds the Kotlin vocabulary for Ghidra's API, the
shims that let one source tree build against Ghidra 10.4 through 12.3, the diagnostics that
analyzers report through, and the option plumbing. It is a library, not an extension: `ghicpp` and
the root `ghistabs` project each ship it in their own `lib/`.

Nothing here knows about stabs or C++ class recovery. Code that needs either belongs in the project
above.

## Layout

Each file in `ghidrakt` is named for the Ghidra concept its extensions attach to.

| File                   | What it holds                                                                                         |
|------------------------|-------------------------------------------------------------------------------------------------------|
| `Addresses.kt`         | `Address` and `AddressSetView` operators (`a + 4`, `a..b`, `a..<b`, set `+`/`-`), alignment, gaps     |
| `Memory.kt`            | Reading typed values, pointers and C strings from memory without laying data in the listing           |
| `Listing.kt`           | `Data` field access by index or name, undefined ranges, clearing code before laying data              |
| `DataTypes.kt`         | Conflict names, category paths, `Structure.lay`/`stretch` and component overlap                       |
| `DtmRegistry.kt`       | `DtmRegistry`: resolves types into a DTM and records which ones this import registered                |
| `Functions.kt`         | Function lookup and iteration, thunks, injected parameters, `functionAtOrCreate`                      |
| `Symbols.kt`           | Qualified names, namespace paths, `buildClassNamespaces`                                              |
| `Pcode.kt`             | `op[i]`, the `asAdd`/`asCopy`/`asCallAddr` accessors, `directCallee`, `asConstant`/`signedConstant`   |
| `StackFrame.kt`        | The bias between gcc's frame offsets and Ghidra's (`frameBias`, `staleFrameShift`)                    |
| `Demangler.kt`         | The memoized GNU demangler and helpers over its `Demangled*` results                                  |
| `LoadedProgram.kt`     | Importing a binary or opening a packed database headless, released with `use { }` or `withProgram`    |
| `GhidraExtensions.kt`  | Wrappers that open and close something: `runTransaction`, `DecompInterface.useWith`, `cancelOnly`     |
| `KotlinExtensions.kt`  | Ghidra-free collection, string and range helpers                                                      |

The subpackages:

- **`ghidrakt.compat`** holds the version shims (see below), `UsesShims`, and the runtime probes in
  `GhidraVersion.kt` (`ECHOES_DROPPED_LINES`, `LOADS_AOUT`). A probe answers a question about the
  installed Ghidra that needs no compile-time variance.
- **`ghidrakt.diagnose`** holds `DiagnosticSink` and its terminals: message log, bookmarks, writer,
  tee. A call with `degrades` set records a degradation, meaning an artifact the event damaged.
  `AnalysisProbe` lets a test read what analyzers reported on a program.
- **`ghidrakt.options`** holds `OptionDescriptor` and its `Bool`/`Enum`/`Serialized`/`Directory`
  kinds. One declaration registers, reads and writes an option through both of Ghidra's option APIs:
  `Options` for analyzers and program info, and `Option` lists for importers and exporters.
  `GPropertiesFormat` is the kotlinx.serialization format that `SerializedOption` stores through.

## Ghidra version shims

`src/main/kotlin` builds against every supported release. Where an API differs between releases,
the difference lives in a versioned source set that Gradle adds or leaves out according to the
Ghidra install it builds against:

- `src/main/kotlin-since<v>` builds against Ghidra `<v>` and later.
- `src/main/kotlin-pre<v>` builds against anything older than `<v>`.

A versioned source set holds two kinds of file:

- **Shims in `ghidrakt.compat`.** An extension that supplies a member an older Ghidra lacks
  (`Settings.isImmutableSettings`, `Program.sourceFileManager`), or a function that both sides
  define differently (`openProgramDb`). Callers reach them through `import ghidrakt.compat.*`.
- **Backports in Ghidra's own packages** (`ghidra.app.util.importer.ProgramLoader`,
  `ghidra.program.model.listing.CommentType`). These stand in for a class an older release does not
  have, so the calling code is the same on every version.

A `kotlin-pre*` shim only resolves on old releases. On a current one, Ghidra's own member wins and
`import ghidrakt.compat.*` looks unused, so an IDE that optimises imports deletes it and breaks the
old builds. A file that calls such a shim carries `@file:UsesShims`, which keeps the import in use.

The commit CI builds against 12.3 only. Only the release workflow builds every supported version,
so run it on a branch that touches a shim or one of its callers.

A runtime probe in `GhidraVersion.kt` must never name a class that a `kotlin-pre*` set backports.
The probe would find the backport and answer true on every release.

## Test fixtures

`src/testFixtures` is shared by every project's tests:

- `ghidrakt.test`: the `must…` assertions (`x mustBe y`), `TestBinaries` (where the binary
  fixtures are), and `ForkTempDir` (a Ghidra temp directory per test fork).
- `ghidrakt.diagnose`: `CapturingSink` and `CountingSink`, for asserting on what code reported.

## Adding code

Put an extension in the file named for its receiver's concept, and add a file when a new concept
appears rather than growing `GhidraExtensions.kt`. Prefer expression bodies, pipelines over loops,
and an extension getter for a derived value. Write a KDoc only where it states a fact about Ghidra
or the input.
