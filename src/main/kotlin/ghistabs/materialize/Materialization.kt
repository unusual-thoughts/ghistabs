@file:UsesShims

package ghistabs.materialize

import ghidra.program.model.data.*
import ghidra.program.model.lang.CompilerSpec
import ghidrakt.*
import ghidrakt.compat.*
import ghistabs.harvest.Type
import ghistabs.parse.CATEGORY
import ghistabs.parse.GlobalTypeDecl
import ghistabs.parse.GlobalTypeId
import ghistabs.parse.TypeDecl
import ghistabs.parse.isVptrFieldName
import ghidra.program.model.data.Enum as GhidraEnum

internal fun DataTypeRegistry.materializeBody(ast: Type, category: CategoryPath, placeholder: DataType): DataType =
    when (val body = ast.body) {
        is TypeDecl.Pointer -> pointerOrOffset(body.inner, "body-pointer-pointee", ast.ghidraName)

        is TypeDecl.Reference -> pointerTo(body.inner, "body-reference-referent", ast.ghidraName)

        // gcc emits anonymous nested aggregates as InlineDef(id, <aggregate body>);
        // resolveRef(body) picks up the harvested ast via getOrMaterialize(body.id)
        // instead of hitting the null `referenced-aggregate` branch.
        is TypeDecl.InlineDef -> resolveRef(body)?.let { cache(body.id, it) } ?: stub(ast, placeholder, body)

        is TypeDecl.Array -> {
            val elem = resolveRef(body.element)
                ?: undef("array-element", ast.ghidraName, body.element, ByteDataType.dataType)
            recordXRefStubAt("array-element", ast.ghidraName, elem)

            // ArrayDataType rejects length<1; FunctionDefinitionDataType reports
            // length=0. Substitute Undefined4 to preserve the array shape.
            val safeElem = if (elem.length < 1) {
                degradation(
                    "array-element-unsized",
                    ast.ghidraName,
                    "${elem::class.simpleName} has length ${elem.length}; substituted Undefined4",
                )
                Undefined4DataType.dataType
            } else {
                elem
            }
            buildArray(body, safeElem, ast.ghidraName)
        }

        // An `@s<bits>;e...;` size (stabs.texinfo §"String Field") is already on the placeholder.
        is TypeDecl.Enum -> body.fillEnum(placeholder as GhidraEnum)

        // Transparent wrappers/primitives resolve through resolveRef (which unwraps const/volatile
        // and routes the builtin-family via BuiltinTable), falling back to the placeholder.
        is TypeDecl.Const, is TypeDecl.Volatile, is TypeDecl.Member,
        is TypeDecl.Range, is TypeDecl.Complex, is TypeDecl.Float, is TypeDecl.Builtin,
        -> resolveRef(body) ?: stub(ast, placeholder, body)

        is TypeDecl.Aggregate -> fillComposite(body, placeholder as Composite, "$category/${ast.ghidraName}")

        is TypeDecl.FreeFunction, is TypeDecl.Method -> functionDefinition(body, category, ast.ghidraName)

        // Alias to the canonical Struct for (kind, tagName). Without this,
        // gcc's ABI-internal typeinfo helpers (`__si_class_type_info_pseudo`)
        // emit `InlineDef(id, XRef(STRUCT,"Foo"))` and we'd materialize an
        // empty `XRef_[...]` Structure at the typeinfo location.
        // Resolver buckets its own degradations for failed lookups.
        is TypeDecl.XRef -> types.byXRef(body)
            ?.let { canonical -> getOrMaterialize(canonical.id)?.let { cache(ast.id, it) } }
            ?: placeholder.markXRefStub()

        is TypeDecl.Void -> VoidDataType()

        // A bare `name:t(id)` forward reference. Resolves to id's real definition when one exists;
        // an unresolved self-loop (id never defined in scope) falls back to the empty [placeholder]
        // stub — an incomplete type, gdb-style. Only a Ref to a *different*, absent id is dangling.
        is TypeDecl.Ref -> getOrMaterialize(body.id)
            ?: if (body.id == ast.id) {
                placeholder
            } else {
                degradation(
                    "dangling-ref",
                    ast.ghidraName,
                    "ref to ${body.id} from ${ast.source}",
                )
                Undefined4DataType.dataType
            }
    }

internal fun DataTypeRegistry.fillComposite(
    body: TypeDecl.Aggregate<GlobalTypeId>,
    placeholder: Composite,
    qualifiedName: String,
): DataType {
    // Insert base classes as inlined components.
    if (placeholder is Structure) {
        fillStructBases(body, placeholder, qualifiedName)
    }

    for ((name, type, offsetBits, sizeBits, isStatic) in body.fields) {
        if (isStatic) continue

        if (isVptrFieldName(name) && placeholder is Structure && inheritedVptrAt(body, placeholder, offsetBits)) {
            debug("vptr-skipped-inherited")
            continue
        }

        val ft = resolveRef(type)?.let { resolvedFt ->
            if (resolvedFt.isUndefined) {
                degradation(
                    "field-resolved-to-undefined",
                    "$qualifiedName.$name",
                    "type=${resolvedFt.name} from $type",
                )
            }
            recordXRefStubAt("field", "$qualifiedName.$name", resolvedFt)
            resolvedFt
        } ?: undef("field-type", "$qualifiedName.$name", type)

        // Zero-length placeholders report length=1 (Ghidra's enforced minimum).
        // Use stab-declared bytes so the field occupies the right slot — otherwise
        // we'd leave sizeBits/8 - 1 bytes as auto-Undefined holes.
        val stabBytes = (sizeBits / 8).toInt()
        val len = when {
            ft.length <= 0 -> stabBytes.takeIf { it > 0 } ?: 4

            ft.isZeroLength && stabBytes > 0 -> {
                // Don't log when ft is a pre-seeded placeholder materializeAll
                // will fill in-place — same DTM object, mutating widens it to
                // its real size. Only log untracked = real unresolvable XRef.
                if (ft !in placeholders.values) {
                    degradation(
                        "field-stub-padded",
                        "$qualifiedName.$name",
                        "type=${ft.name} (zero-length); padding to stab-declared $stabBytes bytes",
                    )
                }
                stabBytes
            }

            else -> ft.length
        }
        // A bitsize narrower than the type, or a bitpos off a byte boundary, is a bitfield. A bitsize of 0
        // is gcc 2.x's unpacked vptr, whose extent is its type's.
        val isBitfield = sizeBits > 0 && (sizeBits < ft.length * 8L || offsetBits % 8 != 0L) &&
            BitFieldDataType.isValidBaseDataType(ft)
        val at = (offsetBits / 8).toInt()
        try {
            when (placeholder) {
                is Structure if isBitfield -> placeholder.insertBitField(offsetBits, sizeBits, ft, name)

                is Structure -> {
                    // The stab itself can overlap two fields, as gcc 2.x's flattened vtable-entry union
                    // `__pfn:19=*16,32,32;__delta2:8,32,16;;` does.
                    // A struct filled a second time re-places each field over itself, which clears nothing.
                    for (field in placeholder.componentsOverlapping(at, len).filter { c ->
                        c.fieldName != name && body.fields.any { it.name == c.fieldName }
                    }) {
                        degradation("field-overlapped", "$qualifiedName.${field.fieldName}", "cleared by $name at +$at")
                    }
                    placeholder.replaceAtOffset(at, ft, len, name, null)
                }

                is Union if isBitfield -> placeholder.addBitField(ft, sizeBits.toInt(), name, null)

                is Union -> placeholder.add(ft, name, null)

                else -> {}
            }
        } catch (e: Exception) {
            degradation(
                "field-dropped",
                "$qualifiedName.$name",
                e.message,
            )
        }
    }

    // A class with virtual bases, or with a base [buildClasses] places, is [buildClasses]'s to finish, and to
    // report. Any other struct is reported once [materializeAll] has filled every type: a member whose
    // type is still an empty placeholder holds one byte until that type is filled and widens it, so
    // checking now would count the rest as a hole (`tagVARIANT`, whose only member is an anonymous union
    // filled after it).
    if (placeholder is Structure && !types.hasVirtualBase(body) && basesFilledByClassStructBuilder(body).isEmpty()) {
        holesToReport += placeholder to qualifiedName
    }

    return placeholder
}

/**
 * The stab's bitpos counts from the first byte in memory order: from its least significant bit on a
 * little-endian target, from its most significant on a big-endian one. Ghidra's bitOffset is the
 * field's left shift within the storage unit, so a big-endian one counts back from the unit's end.
 */
private fun Structure.insertBitField(offsetBits: Long, sizeBits: Long, ft: DataType, name: String) {
    val byteOffset = (offsetBits / 8).toInt()
    val bitInByte = (offsetBits % 8).toInt()
    val byteWidth = (bitInByte + sizeBits.toInt() + 7) / 8
    val bitOffset = if (dataOrganization.isBigEndian) byteWidth * 8 - bitInByte - sizeBits.toInt() else bitInByte
    insertBitFieldAt(byteOffset, byteWidth, bitOffset, ft, sizeBits.toInt(), name, null)
}

/**
 * Reports runs ≥ 4 bytes of unnamed Undefined1 (Ghidra autofills empty bytes with Undefined1
 * components so consecutive components are always contiguous — a naive offset-gap detector never fires),
 * except the struct's [tail padding][Structure.isTailPadding].
 */
internal fun DataTypeRegistry.reportHoles(struct: Structure, qualifiedName: String) {
    val holes = struct.detectUndefinedRuns(minRunBytes = 4).filterNot(struct::isTailPadding)
    diagnostics.recordStructGaps(qualifiedName, holes)
    if (holes.isEmpty()) return
    val bytesInHoles = holes.sumOf { (it.lengthBits / 8).toInt() }
    val totalBytes = struct.length
    if (totalBytes > 0 && bytesInHoles * 4 >= totalBytes) {
        // ≥25% Undefined1 — catches the bouniaf "base invisible" pattern.
        degradation(
            "struct-mostly-undefined",
            qualifiedName,
            "$bytesInHoles of $totalBytes bytes are unnamed Undefined1 across ${holes.size} run(s)",
        )
    }
}

/** [fallback] is overridden where an Undefined-family substitute would be re-read by Ghidra — see
 *  the array sites, which pass [ByteDataType]. */
internal fun DataTypeRegistry.undef(
    category: String,
    at: String,
    decl: GlobalTypeDecl? = null,
    fallback: DataType = Undefined4DataType.dataType,
    detail: String? = decl?.toString() ?: "no domain stated",
): DataType {
    degradation(category, at, detail)
    return fallback
}

/**
 * The empty seeded [placeholder], handed back because the wrapper/builtin body never resolved. The
 * type keeps its real name and category but carries no layout, so the site is named here rather than
 * left for [computeDegraded] to infer from the shape.
 */
private fun DataTypeRegistry.stub(ast: Type, placeholder: DataType, body: GlobalTypeDecl): DataType {
    degradation("body-unresolved", ast.ghidraName, body.toString())
    return placeholder
}

/**
 * Pointer/reference construction shared by [resolveRef] (reference sites) and [materializeBody]
 * (definition sites): wrap the resolved [pointee] in a target-sized [PointerDataType], degrading to
 * [undef] under the caller's [label]/[at] when the pointee doesn't resolve.
 */
private fun DataTypeRegistry.pointerTo(pointee: GlobalTypeDecl, label: String, at: String): PointerDataType =
    PointerDataType(resolveRef(pointee) ?: undef(label, at, pointee), dtm.dataOrganization.pointerSize, dtm)

private fun DataTypeRegistry.pointerOrOffset(pointee: GlobalTypeDecl, label: String, at: String): DataType =
    memberPointerTo(pointee) ?: pointerTo(pointee, label, at)

/**
 * Resolve a TypeDecl reference site to a DataType. Struct and enum bodies return null (they only have
 * identity through their owning TypeAst id; use [DataTypeRegistry.getOrMaterialize] for those).
 */
fun DataTypeRegistry.resolveRef(decl: GlobalTypeDecl): DataType? = when (decl) {
    is TypeDecl.Void -> VoidDataType()

    is TypeDecl.Ref -> getOrMaterialize(decl.id)

    is TypeDecl.InlineDef -> getOrMaterialize(decl.id) ?: resolveRef(decl.inner)?.let { cache(decl.id, it) }

    is TypeDecl.Range, is TypeDecl.Complex, is TypeDecl.Float, is TypeDecl.Builtin ->
        resolveBuiltin(decl)

    is TypeDecl.Pointer -> pointerOrOffset(decl.inner, "pointer-pointee", "(anon)")

    is TypeDecl.Reference -> pointerTo(decl.inner, "reference-referent", "(anon)")

    is TypeDecl.Const -> resolveRef(decl.inner)

    is TypeDecl.Volatile -> resolveRef(decl.inner)

    is TypeDecl.Member -> memberPointer()

    // ByteDataType (not Undefined1) for unresolved elements: Undefined1 is
    // type-equivalent to Ghidra's auto-analysis "undefined" bytes, so a downstream
    // data-ref analyzer will recoalesce our array into `undefined4`.
    is TypeDecl.Array -> buildArray(
        decl,
        resolveRef(decl.element) ?: undef("array-element", "(anon)", decl.element, ByteDataType.dataType),
        "(anon)",
    )

    is TypeDecl.FreeFunction, is TypeDecl.Method ->
        functionDefinition(decl, CategoryPath("/stabs/unnamed"), "FUNCTION_${decl.hashCode()}", "FunctionT(anon)")

    // XRef → canonical TypeAst by (kind, tagName), then materialized DataType
    // by id. Unified across struct/union/class/enum.
    is TypeDecl.XRef -> types.byXRef(decl)?.let { getOrMaterialize(it.id) }

    // Aggregate bodies — meaningful only via owning TypeId; see KDoc.
    is TypeDecl.Aggregate, is TypeDecl.Enum -> {
        debug("referenced-aggregate", "asked for ref to $decl")
        null
    }
}

/**
 * Fill the pre-registered enum [placeholder] in place (its size was fixed at creation, see
 * [makePlaceholder]) and return it, so one DTM-resident Enum is both the cycle-break stub and
 * the final type — no colliding second copy. bool doesn't reach this path — it comes through
 * BuiltinTable slot -16.
 */
private fun TypeDecl.Enum<GlobalTypeId>.fillEnum(placeholder: GhidraEnum): DataType = placeholder.apply {
    for ((mname, mval) in members) add(mname, mval)
}

/**
 * An unsized declaration (`static const id* const _S_id_ctype[];`, `ar(0,7);0;-1;`) is a zero-element
 * array, which is what Ghidra makes of `T x[]`. An absurdly long one has to be substituted.
 */
internal fun DataTypeRegistry.buildArray(decl: TypeDecl.Array<*>, elem: DataType, at: String): ArrayDataType {
    val declared = decl.declaredElements
    val count = (declared ?: 0L).coerceAtMost(Int.MAX_VALUE.toLong())
    if (declared != null && declared != count) {
        degradation("array-count-substituted", at, "declared=$declared, built as [$count]")
    }
    return ArrayDataType(elem, count.toInt(), elem.length)
}

/**
 * The FunctionDefinition for a stab `f` or `#` signature [sig]. A method's takes `this` from the domain
 * the `#` states, under `__thiscall`.
 */
internal fun DataTypeRegistry.functionDefinition(
    sig: TypeDecl.Callable<GlobalTypeId>,
    category: CategoryPath,
    name: String,
    at: String = name,
): FunctionDefinitionDataType = when (sig) {
    is TypeDecl.FreeFunction -> buildFunctionDefinition(category, name, sig, at = at)

    is TypeDecl.Method -> buildFunctionDefinition(
        category,
        name,
        sig,
        thisType = thisTypeFor(sig, at),
        at = at,
    )
}

/**
 * The parameter types a stab signature lists, a method's `this` first. gcc ends a method's list with a
 * void sentinel, which goes: ParameterDefinitionImpl refuses void. A void or unresolved type anywhere
 * else becomes `undefined4`, so the arity holds.
 */
fun DataTypeRegistry.signatureParams(params: List<GlobalTypeDecl>, at: String): List<DataType> {
    val resolved = params.map { resolveRef(it) }
    return resolved.dropLast(if (resolved.lastOrNull().isVoid) 1 else 0).mapIndexed { i, dt ->
        when {
            dt == null -> undef("function-param", "$at[$i]", detail = "void mid-list; Undefined4 keeps the arity")
            dt.isVoid -> undef("function-param-void", "$at[$i]", params[i])
            else -> dt
        }
    }
}

/** Void, or a typedef of it, which a parameter can't be either. */
private val DataType?.isVoid get() = ((this as? TypeDef)?.baseDataType ?: this) is VoidDataType

/**
 * Build a FunctionDefinition (not yet added to DTM) from stab types. Resolves
 * [ret] via [resolveRef] and [params] via [signatureParams], and applies [callingConvention] if the
 * program's CompilerSpec accepts it. [stubFormals] are the parameters after `this` for a gcc 2.x stub
 * (`##<ret>;`), which states none; only the mangled name has them.
 */
fun DataTypeRegistry.buildFunctionDefinition(
    category: CategoryPath,
    name: String,
    sig: TypeDecl.Callable<GlobalTypeId>,
    thisType: DataType? = null,
    at: String = name,
    stubFormals: List<DataType> = emptyList(),
) = FunctionDefinitionDataType(category, name, dtm).apply {
    returnType = resolveRef(sig.ret) ?: run {
        degradation("function-ret-untyped", at, sig.ret.toString())
        VoidDataType()
    }
    // gcc `#` method form puts `this` AS THE FIRST PARAM (gdb stabsread.c::read_args:
    // "We should read at least the `this` parameter here."). When [thisType] is set we
    // just name the first param `this`.
    val argDefs = signatureParams(sig.params, at).mapIndexed { i, dt ->
        ParameterDefinitionImpl(if (i == 0 && thisType != null) "this" else "arg$i", dt, null)
    }.toMutableList()
    // A method's list always starts with `this`. A stub states no list at all, and is gcc 2.x's
    // normal form; any other method without one is gdb read_args' broken-emitter complaint. Without
    // `this`, a __thiscall FD with arity 0 silently produces a wrong-shaped signature.
    if (thisType != null && argDefs.isEmpty()) {
        val safe = if (thisType is VoidDataType) PointerDataType(VoidDataType(), dtm) else thisType
        argDefs += ParameterDefinitionImpl("this", safe, null)
        argDefs += stubFormals.mapIndexed { i, dt -> ParameterDefinitionImpl("arg${i + 1}", dt, null) }
        if ((sig as? TypeDecl.Method)?.cls != null) {
            degradation("function-this-synthesized", at, "method signature carried no `this` param")
        }
    }
    setArguments(*argDefs.toTypedArray())
    // Skip unsupported conventions (e.g. __thiscall on x86-64 ELF would throw
    // when the FD attaches to the DTM).
    if (thisType != null && CompilerSpec.CALLING_CONVENTION_thiscall in dtm.knownCallingConventionNames) {
        runCatching { setCallingConvention(CompilerSpec.CALLING_CONVENTION_thiscall) }
            .onFailure { degradation("function-calling-convention", at, "$callingConvention rejected: ${it.message}") }
    }
}

fun DataTypeRegistry.materializeAll(): Int {
    // Two phases: (1) materialize each CanonicalGroup winner into its (cat,name)
    // slot and alias members to it; (2) non-registerable top-level asts
    // (FunctionT, Method, XRef aliases) via materializeTopLevel() — byId only, no DTM slot.
    dtm.runTransaction("ghistabs build types") {
        // Pre-seed placeholders for every member id so Ref(id) cycle-breaks during
        // body materialization. Struct/Union and Enum placeholders go into the DTM
        // up-front so later in-place mutations land on the DTM-resident object — and a
        // Ref resolved before the winner materializes pulls in that one object, not an
        // empty second copy that would collide with the filled type (`.conflict`).
        for (located in byLocation.values) {
            located.seedPlaceholder()
        }

        monitor.initialize(byLocation.size.toLong(), "Stabs: materializing types")
        for (located in byLocation.values) {
            monitor.increment()
            located.materialize()
        }

        materializeTypedefs()

        // Non-registerable top-level typeAsts (XRef body, FunctionT, Method, …)
        for (ast in types.allTypes) {
            materializeTopLevel(ast)
        }

        for ((struct, qualifiedName) in holesToReport) reportHoles(struct, qualifiedName)
    }
    return allRegistered.size
}

/**
 * Every named typedef declaration ("unsigned int", "char", `ofstream`, …) — not XRefTargets, so
 * absent from byCanonicalKey, but stabs gives them names worth exposing as typedef aliases. Grouped
 * by ghidraName for one typedef per logical name.
 *
 * Each declaration's own id resolves to that typedef, not to its target: gcc emits `ofstream os` as
 * `os:(28,23)` — the typedef's id — so resolving through to the target is what printed
 * `basic_ofstream<char,…>` for a variable declared `ofstream`. Independent of `OPT_SHORTEN_TYPEDEFS`,
 * which governs only the [shortenTypedefs] rename pass; the declared type is the typedef either way.
 */
private fun DataTypeRegistry.materializeTypedefs() {
    for ((ghidraName, asts) in types.namedTypedefs) {
        // Per-ast: gcc reuses one name for many types — `_ValueType:t(1,169)=(0,9)` in one CU,
        // `=(0,11)` in the next — so a shared typedef would give the wrong size and a `.conflict`.
        val targets = asts.associate { it.id to (namedBuiltin(ghidraName, it.body) ?: resolveRef(it.body)) }
        // One shared typedef under /stabs (or root for primitives) for
        // DemanglerReplacer to substitute into `/Demangler/*` stubs.
        val firstBody = asts.first().body
        val typedefTarget = namedBuiltin(ghidraName, firstBody) ?: resolveRef(firstBody) ?: run {
            warn("named-typedef-unresolved", "$ghidraName: no target type, typedef not registered")
            for ((id, target) in targets) cacheIfAbsent(id, target)
            continue
        }
        // §20: when the target already carries this exact name (a `typedef struct {…}
        // Name;` whose anonymous aggregate we named after the typedef, then merged with
        // the named copy), a same-named `/stabs` typedef is just a second DataType with
        // the identical name. Ghidra resolves a struct/enum's display name across all
        // same-named DataTypes, so the duplicate destabilizes it — the named type suffices.
        if (typedefTarget.name == ghidraName) {
            for ((id, target) in targets) cacheIfAbsent(id, target)
            continue
        }
        val category = if (resolveBuiltin(firstBody) != null && builtinNamed(ghidraName) == null) {
            CategoryPath.ROOT
        } else {
            CATEGORY
        }
        val typedef = register(TypedefDataType(category, ghidraName, typedefTarget, dtm))
        // A typedef has its own id (`ofstream:t(28,23)=(28,24)=xs…`), so `ofstream os` is emitted as
        // `os:(28,23)` — resolving that to the target is what made the decompiler print
        // `basic_ofstream<char,…>` for it. The declared type is the typedef, so this is unconditional.
        // Ids whose own target isn't the one the shared typedef names keep it: `_ValueType` is a
        // different type per instantiation, and only the first won the typedef.
        for ((id, target) in targets) cacheIfAbsent(id, if (target === typedefTarget) typedef else target)
    }
}

/**
 * The primitive [body] resolves to, or Ghidra's own builtin of that [name] where it has the same width.
 * gcc emits C++'s `wchar_t` as a plain range, `wchar_t:t(0,21)=r(0,21);0;65535;` on mingw, and Ghidra
 * roots its `wchar_t` as a WideCharDataType sized by the compiler spec.
 */
private fun DataTypeRegistry.namedBuiltin(name: String, body: GlobalTypeDecl): DataType? =
    resolveBuiltin(body)?.let { primitive ->
        builtinNamed(name)?.takeIf { it.length == primitive.length } ?: primitive
    }

/**
 * Ghidra's builtin called [name], at this program's widths. Where it disagrees with the stab, a root typedef
 * of the same name forks `.conflict` against it: Ghidra opens mingw PEs with the gcc spec, whose 4-byte
 * `wchar_t` is not mingw's 2.
 */
private fun DataTypeRegistry.builtinNamed(name: String): DataType? =
    BuiltInDataTypeManager.getDataTypeManager().getDataType(CategoryPath.ROOT, name)?.clone(dtm)

/** Materialize a non-registerable top-level ast (XRef alias, FunctionT, Method). */
internal fun DataTypeRegistry.materializeTopLevel(ast: Type): DataType = cacheIfAbsent(ast.id) {
    // RTTI pseudo-types and primitives resolve to their authoritative layout — a final type, so it
    // must not fall through to the XRef-stub path below (which would file it under xrefStubs and
    // flag every _ZTI global as a `degraded-*-typed-xref-stub` false alarm).
    ast.substitute()
        ?: types.byXRef(ast)?.let { materializeTopLevel(it) }
        ?: materializeBody(ast, CATEGORY, ast.seedPlaceholder("ref-stub"))
}
