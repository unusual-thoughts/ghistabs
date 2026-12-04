package ghicpp.recover

import ghicpp.ClassStructsFixtureTest
import ghidrakt.test.mustBe
import org.junit.jupiter.api.Test

/**
 * `features/locals.cc`, stripped, through the whole analysis: `Buffer` and `Guard` have no vtable and live only
 * on `work`'s stack, so the class pass learns of them only from what the unwinding calls on them, and each gets a
 * class off its destructor and the first function called on the same local. [buffer] and [guard] are each class's
 * constructor and destructor, as offsets from the image base.
 */
abstract class LocalsFixtureIntegrationTest(
    fixture: String,
    private val buffer: Pair<Long, Long>,
    private val guard: Pair<Long, Long>,
    compiler: String = "gcc",
    disabled: List<String> = emptyList(),
) : ClassStructsFixtureTest(fixture, compiler, disabled = disabled) {
    private fun nameAt(offset: Long) =
        program.functionManager.getFunctionAt(program.imageBase.add(offset))?.getName(true)

    private fun structorNames(structors: Pair<Long, Long>) = listOf(nameAt(structors.first), nameAt(structors.second))

    @Test
    fun `each local's constructor and destructor are a class's own`() {
        val classes = listOf(buffer, guard).map { structors ->
            val cls = nameAt(structors.second)?.substringBefore("::").orEmpty()
            structorNames(structors) mustBe listOf("$cls::$cls", "$cls::~$cls")
            cls
        }
        classes.all { it.startsWith("NPKlass_") } mustBe true
        classes.distinct().size mustBe 2
    }
}

/** gcc 12, i386 PIE: its cleanup pad before `_Unwind_Resume` passes the local on the stack. */
class LocalsGcc12IntegrationTest :
    LocalsFixtureIntegrationTest("locals_elf_gcc12_stripped", buffer = 0x120aL to 0x1242L, guard = 0x12baL to 0x12deL)

/** gcc 13, x86-64 PIE: its pad passes the local in RDI and jumps over the stack protector's failure call. */
class LocalsGcc13IntegrationTest :
    LocalsFixtureIntegrationTest(
        "locals_elf64_gcc13_stripped",
        buffer = 0x126aL to 0x12a2L,
        guard = 0x130eL to 0x133aL,
    )

/** MinGW gcc 4.2.1, PE32: SJLJ, whose pad runs from where the registration resumes after a throw. */
class LocalsMingwIntegrationTest :
    LocalsFixtureIntegrationTest(
        "locals_gcc421_stripped.exe",
        buffer = 0x149cL to 0x1458L,
        guard = 0x13b8L to 0x13e0L,
    )

/** clang-cl, MSVC ABI, x86: its unwind funclets set `ebp` to the parent's frame before destroying the local. */
class LocalsMsvcClangIntegrationTest :
    LocalsFixtureIntegrationTest(
        "locals_msvc_clang.exe",
        buffer = 0x1000L to 0x1040L,
        guard = 0x10b0L to 0x10e0L,
        compiler = "windows",
    )

/** gcc 13, AArch64 PIE: its pad passes the local in x0 and resumes through `_Unwind_Resume`. */
class LocalsAarch64IntegrationTest :
    LocalsFixtureIntegrationTest(
        "locals_elf_aarch64_gcc13_stripped",
        buffer = 0xc18L to 0xc54L,
        guard = 0xcccL to 0xd04L,
    )

/** gcc 13, 32-bit ARM, Thumb-2 PIE: ARM EHABI, whose pad passes the local in r0 and ends in `__cxa_end_cleanup`. */
class LocalsArmIntegrationTest :
    LocalsFixtureIntegrationTest(
        "locals_elf_arm_gcc13_stripped",
        buffer = 0x848L to 0x872L,
        guard = 0x8beL to 0x8e6L,
    )

/**
 * MSVC 19.44, x86: its unwind funclets load the local's address in ECX and jump to its destructor. Function ID is
 * off: it takes these few-instruction structors for the CRT's `Concurrency::details::_StackGuard`'s.
 */
class LocalsMsvcIntegrationTest :
    LocalsFixtureIntegrationTest(
        "locals_msvc.exe",
        buffer = 0x1000L to 0x1040L,
        guard = 0x10a0L to 0x10d0L,
        compiler = "windows",
        disabled = listOf("Function ID"),
    )
