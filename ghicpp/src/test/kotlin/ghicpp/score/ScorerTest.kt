package ghicpp.score

import ghicpp.Access
import ghicpp.ClassNaming
import ghicpp.MemberAttrs
import ghicpp.VirtKind
import ghicpp.abi.itanium.ItaniumStructor
import ghicpp.hierarchy.ClassHierarchy
import ghicpp.hierarchy.ClassHierarchy.*
import ghidrakt.*
import ghidrakt.test.mustBe
import org.junit.jupiter.api.Test

class ScorerTest {
    private fun fn(at: Long, name: String, virtual: Boolean = false) = Member(
        name,
        DetachedAddresses.at(at),
        MemberKind.FUNCTION,
        attrs = MemberAttrs(virt = VirtKind.VIRTUAL.takeIf { virtual }),
    )

    private fun cls(
        id: Long,
        name: String,
        origin: Origin,
        vftable: Long? = null,
        members: List<Member> = emptyList(),
        bases: List<BaseRef> = emptyList(),
        abstract: Boolean = false,
        size: Long? = null,
    ) = ClassView(
        id, listOf(name), origin,
        vftable?.let { DetachedAddresses.at(it) },
        null, null, null, null, abstract, members, bases, size,
    )

    private fun base(name: String, id: Long?, virtual: Boolean = false, offset: Long? = 0) =
        BaseRef(name, id, virtual, Access.PUBLIC, offset)

    // Shape is abstract; Circle derives from it; Point is a plain struct with a method.
    private val truth = ClassHierarchy(
        listOf(
            cls(
                1,
                "Shape",
                Origin.described("debug info"),
                0x100,
                listOf(fn(0x10, "~Shape", true), fn(0x14, "name", true)),
                abstract = true,
                size = 12,
            ),
            cls(
                2,
                "Circle",
                Origin.described("debug info"),
                0x120,
                listOf(fn(0x20, "Circle"), fn(0x24, "area", true)),
                listOf(base("Shape", 1)),
                size = 20,
            ),
            cls(3, "Point", Origin.described("debug info"), members = listOf(fn(0x30, "mid"))),
            cls(4, "Empty", Origin.described("debug info")),
        ),
    )
    private val truthSnapshot = Snapshot(
        "truth",
        truth,
        mapOf(2L to mapOf(0L to 4, 12L to 8)),
        listOf(VtableExtent(0x100, 0x110, 1), VtableExtent(0x120, 0x130, 2)),
    )

    private fun score(subject: ClassHierarchy, fields: Map<Long, Map<Long, Int>> = emptyMap()) = Scorer(
        Truth(truthSnapshot, Truth.describedScope(truth), sameBinary = true, sameLayout = true),
        Snapshot("subject", subject, fields),
    ).score()

    /** Each `-fp` and `-fn` counter has as many instances as it counts. */
    private fun Scorecard.mustListEveryMiss() {
        for ((name, t) in tallies) {
            (name to instances["$name-fp"].orEmpty().size) mustBe (name to t.fp)
            (name to instances["$name-fn"].orEmpty().size) mustBe (name to t.fn)
        }
    }

    @Test
    fun `a table with no slots right before a group's header goes by its functions, not that group`() {
        // Point's table holds no slots, so its address point is where Shape's group, with its header, begins.
        val shape = truth.classes.first().let {
            it.copy(members = it.members + Member(ClassNaming.VTABLE, DetachedAddresses.at(0xf8), MemberKind.VTABLE))
        }
        val headed = truthSnapshot.copy(
            hierarchy = ClassHierarchy(listOf(shape) + truth.classes.drop(1)),
            vtables = listOf(VtableExtent(0xf8, 0x100, 1)),
        )
        val subject = ClassHierarchy(listOf(cls(10, "Klass_f8", Origin.INFERRED, 0xf8, listOf(fn(0x30, "f")))))
        val card = Scorer(
            Truth(headed, Truth.describedScope(truth), sameBinary = true, sameLayout = true),
            Snapshot("subject", subject),
        ).score()
        card.instances["class-splits-fp"].orEmpty() mustBe emptyList()
        card.tallies["methods"] mustBe Tally(tp = 1)
    }

    @Test
    fun `the truth's scope is what it describes and has a vtable or a function for`() {
        Truth.describedScope(truth) mustBe setOf(1L, 2L, 3L)
    }

    @Test
    fun `a class recovered by its vtable alone matches, and one off a table no class owns is invented`() {
        val subject = ClassHierarchy(
            listOf(
                cls(
                    10,
                    "Klass_100",
                    Origin.INFERRED,
                    0x100,
                    listOf(fn(0x10, "~Klass_100", true)),
                    abstract = true,
                    size = 12,
                ),
                cls(
                    11,
                    "Klass_120",
                    Origin.INFERRED,
                    0x120,
                    listOf(fn(0x24, "vfunction1", true), fn(0x30, "f")),
                    listOf(base("Klass_100", 10)),
                ),
                cls(12, "Klass_200", Origin.INFERRED, 0x200, listOf(fn(0x40, "vfunction1", true))),
            ),
        )
        val card = score(subject, mapOf(11L to mapOf(0L to 4, 12L to 4)))
        card.tallies["classes"] mustBe Tally(tp = 2, fp = 1, fn = 1)
        card.tallies["polymorphic-classes"] mustBe Tally(tp = 2, fp = 1, fn = 0)
        card.tallies["bases"] mustBe Tally(tp = 1)
        card.tallies["abstract"] mustBe Tally(tp = 1)
        // Circle's 0x30 is Point's; Klass_200's 0x40 belongs to no class it was matched to.
        card.tallies["methods"] mustBe Tally(tp = 2, fp = 2, fn = 2)
        card.tallies["virtual-methods"] mustBe Tally(tp = 2, fp = 1, fn = 1)
        card.tallies["structors"] mustBe Tally(tp = 1, fp = 0, fn = 1)
        card.tallies["sizes"] mustBe Tally(tp = 1, fn = 1)
        card.tallies["fields"] mustBe Tally(tp = 2)
        card.tallies["field-sizes"] mustBe Tally(tp = 1, fp = 1)
        card.instanceLines() mustBe listOf(
            "classes-fn `Point` (debug info)",
            "classes-fp invented `Klass_200` (inferred, vftable 00000200)",
            "field-sizes-fp `Circle`+12: 4, is 8",
            "methods-fn `Circle::Circle` 20",
            "methods-fn `Shape::name` 14",
            "methods-fp 30 of `Circle`: is `Point`'s",
            "methods-fp 40 of unmatched `Klass_200`",
            "polymorphic-classes-fp invented `Klass_200` (inferred, vftable 00000200)",
            "sizes-fn `Circle`: none, is 20",
            "structors-fn 20 of `Circle`",
            "virtual-methods-fn `Shape::name` 14",
            "virtual-methods-fp 40 of unmatched `Klass_200`",
        )
        card.mustListEveryMiss()
    }

    @Test
    fun `a second class off the same truth class is a split, and a wrong base is false and missed`() {
        val subject = ClassHierarchy(
            listOf(
                cls(10, "Shape", Origin.ITANIUM_RTTI, 0x100),
                cls(11, "Circle", Origin.ITANIUM_RTTI, 0x120, bases = listOf(base("Shape", 10, virtual = true))),
                cls(12, "Klass_124", Origin.INFERRED, 0x124),
            ),
        )
        val card = score(subject)
        card.tallies["classes"] mustBe Tally(tp = 2, fp = 0, fn = 1)
        card.tallies["class-splits"] mustBe Tally(tp = 1, fp = 1)
        card.tallies["bases"] mustBe Tally(tp = 0, fp = 1, fn = 1)
        card.tallies["abstract"] mustBe Tally(fn = 1)
        card.instances["classes-fp"] mustBe null
        card.instances["class-splits-fp"] mustBe listOf("`Klass_124` (inferred, vftable 00000124) of `Circle`")
        card.instances["bases-fp"] mustBe listOf("`Shape` (virtual) of `Circle`")
        card.instances["bases-fn"] mustBe listOf("`Shape` of `Circle`")
        card.mustListEveryMiss()
    }

    @Test
    fun `a class only named, with no vtable or function, stands for its truth class only when no other does`() {
        val subject = ClassHierarchy(
            listOf(
                cls(
                    10,
                    "Shape",
                    Origin.NAMESPACE_ALONE,
                    members = listOf(Member("RTTI_Type_Descriptor", DetachedAddresses.at(0x500), MemberKind.RTTI)),
                ),
                cls(11, "Klass_100", Origin.INFERRED, 0x100, abstract = true),
                cls(12, "Klass_120", Origin.INFERRED, 0x120, bases = listOf(base("Klass_100", 11))),
            ),
        )
        val card = score(subject)
        card.tallies["vftables"] mustBe Tally(tp = 2)
        card.tallies["bases"] mustBe Tally(tp = 1)
        card.tallies["abstract"] mustBe Tally(tp = 1)
        card.instances["class-splits-fp"] mustBe listOf("`Shape` (namespace) of `Shape`")
        card.mustListEveryMiss()
    }

    @Test
    fun `a split's functions count for the class it is a piece of`() {
        val subject = ClassHierarchy(
            listOf(
                cls(10, "NPKlass_20", Origin.INFERRED, members = listOf(fn(0x20, "NPKlass_20"))),
                cls(11, "NPKlass_24", Origin.INFERRED, members = listOf(fn(0x24, "NPKlass_24"))),
            ),
        )
        val card = score(subject)
        card.tallies["classes"] mustBe Tally(tp = 1, fp = 0, fn = 2)
        card.tallies["class-splits"] mustBe Tally(tp = 0, fp = 1)
        card.tallies["methods"] mustBe Tally(tp = 2, fp = 0, fn = 0)
        card.mustListEveryMiss()
    }

    @Test
    fun `a class holding one function of another's goes by its structor`() {
        val subject = ClassHierarchy(
            listOf(cls(10, "NPKlass_20", Origin.INFERRED, members = listOf(fn(0x20, "NPKlass_20"), fn(0x30, "f")))),
        )
        val card = score(subject)
        card.tallies["classes"] mustBe Tally(tp = 1, fp = 0, fn = 2)
        card.instances["methods-fp"] mustBe listOf("30 of `Circle`: is `Point`'s")
        card.mustListEveryMiss()
    }

    @Test
    fun `counters are each attribute's three tallies`() {
        Scorecard(mapOf("classes" to Tally(3, 1, 2))).counters() mustBe
            mapOf("classes-tp" to 3L, "classes-fp" to 1L, "classes-fn" to 2L)
    }

    @Test
    fun `a base with no vtable nor function counts found, but not missed`() {
        val withEmpty = ClassHierarchy(
            truth.classes.map { if (it.id == 2L) it.copy(bases = it.bases + base("Empty", 4, offset = 4)) else it },
        )

        fun card(subject: ClassHierarchy) = Scorer(
            Truth(truthSnapshot.copy(hierarchy = withEmpty), Truth.describedScope(withEmpty), true, true),
            Snapshot("subject", subject),
        ).score()

        val missed =
            card(
                ClassHierarchy(
                    listOf(cls(10, "Circle", Origin.ITANIUM_RTTI, 0x120, bases = listOf(base("Shape", null)))),
                ),
            )
        missed.tallies["bases"] mustBe Tally(tp = 1)
        missed.notes mustBe listOf("base `Empty` of `Circle`: no vtable nor function to find it by")
        val found = card(
            ClassHierarchy(
                listOf(
                    cls(
                        10,
                        "Circle",
                        Origin.ITANIUM_RTTI,
                        0x120,
                        bases = listOf(base("Shape", null), base("Empty", 11)),
                    ),
                    cls(11, "Empty", Origin.ITANIUM_RTTI),
                ),
            ),
        )
        found.tallies["bases"] mustBe Tally(tp = 2)
    }

    @Test
    fun `a truth base named without its namespace goes by its leaf name, and one with no class is not missed`() {
        val unqualified = ClassHierarchy(
            truth.classes.map {
                when (it.id) {
                    2L -> it.copy(bases = it.bases + base("Empty", null, offset = 4) + base("Nowhere", null))
                    4L -> it.copy(path = listOf("ns", "Empty"))
                    else -> it
                }
            },
        )
        val card = Scorer(
            Truth(truthSnapshot.copy(hierarchy = unqualified), Truth.describedScope(unqualified), true, true),
            Snapshot(
                "subject",
                ClassHierarchy(
                    listOf(
                        cls(
                            10,
                            "Circle",
                            Origin.ITANIUM_RTTI,
                            0x120,
                            bases = listOf(base("Shape", null), base("Empty", 11)),
                        ),
                        ClassView(
                            11, listOf("ns", "Empty"), Origin.ITANIUM_RTTI,
                            null, null, null, null, null, false, emptyList(), emptyList(), null,
                        ),
                    ),
                ),
            ),
        ).score()
        card.tallies["bases"] mustBe Tally(tp = 2)
        card.notes mustBe listOf("base `?Nowhere` of `Circle`: no vtable nor function to find it by")
    }

    @Test
    fun `a destructor variant no truth vtable slot holds is not a virtual method`() {
        val d0 = fn(0x10, "~Shape", true).copy(variants = listOf(ItaniumStructor.DELETING_DTOR))
        val unslotted = ClassHierarchy(
            truth.classes.map { c -> if (c.id == 1L) c.copy(members = listOf(d0) + c.members.drop(1)) else c },
        )

        fun card(slots: Set<Long>?) = Scorer(
            Truth(truthSnapshot.copy(hierarchy = unslotted), Truth.describedScope(unslotted), true, true),
            Snapshot(
                "subject",
                ClassHierarchy(
                    listOf(cls(10, "Shape", Origin.ITANIUM_RTTI, 0x100), cls(11, "Circle", Origin.ITANIUM_RTTI, 0x120)),
                ),
            ),
            slots,
        ).score()
        card(null).tallies["virtual-methods"] mustBe Tally(fn = 3)
        card(setOf(0x14L, 0x24L)).tallies["virtual-methods"] mustBe Tally(fn = 2)
    }

    @Test
    fun `a class template's structors go by its name less the template arguments`() {
        // g++'s stabs name a template's constructor and destructor without its arguments.
        val box = cls(5, "Box<int>", Origin.described("debug info"), 0x140, listOf(fn(0x50, "Box"), fn(0x54, "~Box")))
        val boxTruth = ClassHierarchy(listOf(box))
        val card = Scorer(
            Truth(truthSnapshot.copy(hierarchy = boxTruth), Truth.describedScope(boxTruth), true, true),
            Snapshot(
                "subject",
                ClassHierarchy(
                    listOf(cls(10, "Box<int>", Origin.ITANIUM_RTTI, 0x140, listOf(fn(0x50, "Box"), fn(0x54, "~Box")))),
                ),
            ),
        ).score()
        card.tallies["structors"] mustBe Tally(tp = 2)
    }

    @Test
    fun `a vftable claimed for a polymorphic class the binary has no vtable of is not scored`() {
        val up = cls(5, "Up", Origin.described("debug info"), members = listOf(fn(0x50, "g", true)))
        val plain = cls(6, "Plain", Origin.described("debug info"), members = listOf(fn(0x60, "h")))
        val upTruth = ClassHierarchy(listOf(up, plain))
        val card = Scorer(
            Truth(
                truthSnapshot.copy(hierarchy = upTruth, vtables = emptyList()),
                Truth.describedScope(upTruth),
                true,
                true,
            ),
            Snapshot(
                "subject",
                ClassHierarchy(
                    listOf(
                        cls(10, "Up", Origin.ITANIUM_RTTI, 0x140, listOf(fn(0x50, "g", true))),
                        cls(11, "Plain", Origin.ITANIUM_RTTI, 0x160, listOf(fn(0x60, "h"))),
                    ),
                ),
            ),
        ).score()
        card.tallies["vftables"] mustBe Tally(fp = 1)
        card.instances["vftables-fp"] mustBe listOf("${DetachedAddresses.at(0x160)} of `Plain`")
    }

    @Test
    fun `a field typed as the truth types it scores, one typed otherwise is wrong, one left undefined is missed`() {
        val typed = truthSnapshot.copy(fields = mapOf(2L to mapOf(0L to 4, 4L to 4, 8L to 4, 12L to 8)))
            .copy(fieldTypes = mapOf(2L to mapOf(0L to VPTR, 4L to "int", 8L to "Shape *", 12L to "double")))
        val subject = ClassHierarchy(listOf(cls(10, "Circle", Origin.ITANIUM_RTTI, 0x120)))
        val card = Scorer(
            Truth(typed, Truth.describedScope(truth), sameBinary = true, sameLayout = true),
            Snapshot(
                "subject",
                subject,
                // +12 is sized otherwise, so its type isn't compared.
                mapOf(10L to mapOf(0L to 4, 4L to 4, 8L to 4, 12L to 4)),
                fieldTypes = mapOf(10L to mapOf(0L to VPTR, 4L to "uint")),
            ),
        ).score()
        card.tallies["field-types"] mustBe Tally(tp = 1, fp = 1, fn = 1)
        card.instances["field-types-fp"] mustBe listOf("`Circle`+4: uint, is int")
        card.instances["field-types-fn"] mustBe listOf("`Circle`+8: none, is Shape *")
        card.mustListEveryMiss()
    }

    @Test
    fun `a method with the truth's return and parameter types scores, an undefined one is missed`() {
        fun sig(at: Long, name: String, signature: String, parameters: String) =
            fn(at, name).copy(signature = signature, parameters = parameters)
        val shape = truth.classes[0].copy(
            members = listOf(
                sig(0x10, "~Shape", "void ~Shape(Shape * this)", "()"),
                sig(0x14, "name", "char * name(Shape * this, int n)", "(int)"),
            ),
        )
        val circle = truth.classes[1].copy(
            members = listOf(
                sig(0x20, "Circle", "void Circle(Circle * this, int r)", "(int)"),
                sig(0x24, "area", "undefined area(Circle * this)", "()"),
            ),
        )
        val signed = ClassHierarchy(listOf(shape, circle) + truth.classes.drop(2))
        val subject = ClassHierarchy(
            listOf(
                cls(
                    10,
                    "Shape",
                    Origin.ITANIUM_RTTI,
                    0x100,
                    listOf(
                        sig(0x10, "vfunction0", "undefined vfunction0(Shape * this)", "()"),
                        // Ghidra doesn't know this one is a method, so `this` stays in its parameters.
                        sig(
                            0x14,
                            "vfunction1",
                            "char * vfunction1(int * param_1, undefined4 param_2)",
                            "(int *, undefined4)",
                        ),
                    ),
                ),
                cls(
                    11,
                    "Circle",
                    Origin.ITANIUM_RTTI,
                    0x120,
                    listOf(
                        sig(0x20, "Circle", "void Circle(Circle * this)", "()"),
                        sig(0x24, "area", "float area(Circle * this)", "()"),
                    ),
                ),
            ),
        )
        val card = Scorer(
            Truth(
                truthSnapshot.copy(hierarchy = signed),
                Truth.describedScope(signed),
                sameBinary = true,
                sameLayout = true,
            ),
            Snapshot("subject", subject),
        ).score()
        // The truth leaves Circle::area's return undefined, so only its parameters are scored.
        card.tallies["returns"] mustBe Tally(tp = 2, fn = 1)
        card.tallies["parameters"] mustBe Tally(tp = 2, fp = 1, fn = 1)
        card.instances["returns-fn"] mustBe listOf("`Shape::~Shape` 10: none, is void")
        card.instances["parameters-fp"] mustBe listOf("`Circle::Circle` 20: (), is (int)")
        card.instances["parameters-fn"] mustBe listOf("`Shape::name` 14: none, is (int)")
        card.mustListEveryMiss()
    }

    @Test
    fun `in another binary of the same layout a function is matched by its name and number of parameters`() {
        fun sig(at: Long, name: String, signature: String, parameters: String) =
            fn(at, name).copy(signature = signature, parameters = parameters)
        val circle = truth.classes[1].copy(
            members = listOf(
                sig(0x20, "Circle", "void Circle(Circle * this, double r)", "(double)"),
                sig(0x24, "area", "double area(Circle * this)", "()"),
                sig(0x28, "scale", "void scale(Circle * this, int n)", "(int)"),
                sig(0x2c, "scale", "void scale(Circle * this, long n)", "(long)"),
            ),
        )
        val signed = ClassHierarchy(listOf(truth.classes[0], circle) + truth.classes.drop(2))
        val subject = ClassHierarchy(
            listOf(
                cls(
                    11,
                    "Circle",
                    Origin.described("DWARF"),
                    0x520,
                    listOf(
                        sig(0x520, "Circle", "void Circle(Circle * this, double r)", "(double)"),
                        sig(0x524, "area", "float area(Circle * this)", "()"),
                        sig(0x528, "scale", "void scale(Circle * this, int n)", "(int)"),
                    ),
                ),
            ),
        )
        val card = Scorer(
            Truth(
                truthSnapshot.copy(hierarchy = signed),
                Truth.describedScope(signed),
                sameBinary = false,
                sameLayout = true,
            ),
            Snapshot("subject", subject),
        ).score()
        // The two scales share a name and a number of parameters, so neither is scored.
        card.tallies["returns"] mustBe Tally(tp = 1, fp = 1)
        card.tallies["parameters"] mustBe Tally(tp = 2)
        card.instances["returns-fp"] mustBe listOf("`Circle::area` 24: float, is double")
    }

    @Test
    fun `a prototype splits at the commas no template or function type encloses`() {
        val m = fn(0x20, "as<int>").copy(signature = "Box * as<int>(Box * this, map<int, int> * m)")
        Prototype.of(m) mustBe Prototype("Box *", listOf("Box *", "map<int, int> *"))
        Prototype.of(m.copy(name = "other")) mustBe null
        splitParameters("()") mustBe emptyList()
        splitParameters("(map<int, int>, int (*)(int, int))") mustBe listOf("map<int, int>", "int (*)(int, int)")
    }
}
