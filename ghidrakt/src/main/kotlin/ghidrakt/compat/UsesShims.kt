package ghidrakt.compat

/**
 * Marks a file that calls compat shims from a `kotlin-pre*` source set. Built against a Ghidra version where
 * those calls resolve to Ghidra's own members, `import ghidrakt.compat.*` looks unused. An IDE optimising imports
 * then drops it, which breaks the build on the versions that need the shim. This annotation keeps the import in
 * use on every version.
 */
@Target(AnnotationTarget.FILE)
@Retention(AnnotationRetention.SOURCE)
annotation class UsesShims
