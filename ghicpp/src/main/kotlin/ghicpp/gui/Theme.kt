package ghicpp.gui

import generic.theme.GColor
import generic.theme.GIcon
import ghicpp.Access
import ghicpp.MemberAttrs
import ghicpp.VirtKind
import ghicpp.gui.Hues.*
import ghicpp.hierarchy.ClassHierarchy.*
import ghidrakt.*
import resources.MultiIconBuilder
import java.awt.BasicStroke
import java.awt.Color
import java.awt.Font
import java.awt.RenderingHints
import java.awt.image.BufferedImage
import java.util.concurrent.ConcurrentHashMap
import javax.swing.Icon
import javax.swing.ImageIcon

internal val CLASS_ICON: Icon = GIcon("icon.plugin.symboltree.node.class")
internal val NAMESPACE_ICON: Icon = GIcon("icon.plugin.symboltree.node.namespace")
internal val ROOT_ICON: Icon = GIcon("icon.plugin.symboltree.node.category.classes.closed")

// Orange as a library's imported members are.
internal val LIBRARY_ICON: Icon by lazy { CLASS_ICON.hueShifted(GREEN.hue, ORANGE.hue) }
internal val UNSOURCED_ICON: Icon by lazy { CLASS_ICON.hueShifted(GREEN.hue, null) }

/** A virtual function's icon struck through, as a slot holding no function's ([UnfilledSlot]). */
internal val UNFILLED_ICON: Icon by lazy {
    MultiIconBuilder(MemberKind.FUNCTION.icon(MemberAttrs(virt = VirtKind.VIRTUAL), false))
        .addCenteredIcon(GIcon("icon.decompiler.action.slash")).build()
}

/** A virtual function's icon badged "f", as a folded stub's in each class holding it ([InheritedSlot.folded]). */
private val FOLDED_ICON: Icon by lazy {
    MemberKind.FUNCTION.icon(MemberAttrs(virt = VirtKind.VIRTUAL), false).badged("f")
}

/** The function icon in a virtual function's hue, muted toward grey and paled, as [inheritedColor]. */
internal val INHERITED_ICON: Icon by lazy {
    val (base, from) = MEMBER_ICONS.getValue(MemberKind.FUNCTION)
    val blue = VirtKind.VIRTUAL.color.hsb()[0]
    base.centered().hueShifted(from, blue).recolored { r, g, b ->
        val (hue, sat, bright) = Color.RGBtoHSB(r, g, b, null)
        val v = bright + (1 - bright) * INHERITED_MUTE.toFloat() / 2
        val rgb = Color.HSBtoRGB(hue, sat * (1 - INHERITED_MUTE.toFloat()), v)
        Triple(rgb shr 16 and 0xff, rgb shr 8 and 0xff, rgb and 0xff)
    }
}

/** The icon a [this] of member is drawn with, untinted. */
internal val MemberKind.icon: Icon get() = MEMBER_ICONS.getValue(this).first

internal val InheritedSlot.icon: Icon get() = if (folded) FOLDED_ICON else INHERITED_ICON

// One icon per kind: the Symbol Tree's own, but for the ABI's objects: a table for a vftable, a struct for a
// whole vtable, which is its header and its vftables, both for a construction vtable's too, an array for a VTT,
// an info sign for RTTI. Each with the hue, in degrees, it is drawn in, which a tint turns from.
private val MEMBER_ICONS: Map<MemberKind, Pair<Icon, Float>> = mapOf(
    MemberKind.VFTABLE to (GIcon("icon.table") to TEAL.hue),
    MemberKind.VTABLE to (GIcon("icon.plugin.composite.editor.provider.structure") to TEAL.hue),
    MemberKind.VTT to (GIcon("icon.ghicpp.classtree.vtt") to TEAL.hue),
    MemberKind.CONSTRUCTION_VTABLE to (GIcon("icon.plugin.composite.editor.provider.structure") to TEAL.hue),
    MemberKind.CONSTRUCTION_VFTABLE to (GIcon("icon.table") to TEAL.hue),
    MemberKind.RTTI to (GIcon("icon.information") to TEAL.hue),
    MemberKind.FUNCTION to (GIcon("icon.plugin.symboltree.node.function") to MAGENTA.hue),
    MemberKind.THUNK to (GIcon("icon.plugin.symboltree.node.function.thunk") to MAGENTA.hue),
    MemberKind.LABEL to (GIcon("icon.plugin.symboltree.node.code") to GREEN.hue),
)

// Each [MemberKind]'s icon per set of attributes, made once when first drawn.
private val memberIcons = ConcurrentHashMap<Triple<MemberKind, MemberAttrs?, Boolean>, Icon>()

/**
 * [this]'s icon in its [attrs]' colours, as the class icons say their kind: the hue of its virtuality
 * ([VirtKind.color]; the function icon's own magenta for a plain member, grey when unknown), darker when
 * private and paler when protected, with a `c`/`v` badge for its cv-qualifiers. An [imported] member is
 * [IMPORTED_COLOR] whatever its virtuality. The program's own vtable or other ABI object, with no
 * attributes, keeps its icon.
 */
internal fun MemberKind.icon(attrs: MemberAttrs?, imported: Boolean): Icon =
    memberIcons.getOrPut(Triple(this, attrs?.copy(), imported)) {
        val (base, from) = MEMBER_ICONS.getValue(this)
        val icon = base.centered()
        if (attrs == null && !imported) return@getOrPut icon
        val hue = if (imported) IMPORTED_COLOR else attrs?.virt?.color
        val to = hue?.hsb()[0]
        val tinted = icon.hueShifted(from, to, attrs?.access)
        val badge = "c".takeIf { attrs?.isConst == true }.orEmpty() + "v".takeIf { attrs?.isVolatile == true }.orEmpty()
        if (badge.isEmpty()) tinted else tinted.badged(badge)
    }

/** [this] icon with [recolor] applied to every pixel's colour channels, alpha kept. */
private fun Icon.recolored(recolor: (Int, Int, Int) -> Triple<Int, Int, Int>): Icon {
    val w = iconWidth.coerceAtLeast(1)
    val h = iconHeight.coerceAtLeast(1)
    val image = BufferedImage(w, h, BufferedImage.TYPE_INT_ARGB)
    image.createGraphics().also { paintIcon(null, it, 0, 0) }.dispose()
    for (y in 0 until h) {
        for (x in 0 until w) {
            val argb = image.getRGB(x, y)
            val (r, g, b) = recolor(argb shr 16 and 0xff, argb shr 8 and 0xff, argb and 0xff)
            image.setRGB(x, y, (argb and 0xff000000.toInt()) or (r shl 16) or (g shl 8) or b)
        }
    }
    return ImageIcon(image)
}

/**
 * [this] icon, drawn in hue [from], turned to hue [to] (degrees), greyed when [to] is null: every pixel's
 * hue rotates by the same angle, so shading in other hues rotates with it, and its saturation and
 * brightness stay. Then darkened for [Access.PRIVATE] or paled for [Access.PROTECTED]. Grey pixels stay grey.
 */
private fun Icon.hueShifted(from: Float, to: Float?, access: Access? = null): Icon {
    val shift = ((to ?: from) - from)
    return recolored { r, g, b ->
        val (hue, sat, bright) = Color.RGBtoHSB(r, g, b, null)
        var s = if (to == null) 0f else sat
        var v = bright
        when (access) {
            Access.PRIVATE -> v *= (1 - PRIVATE_SHADE).toFloat()

            Access.PROTECTED -> {
                s *= (1 - PROTECTED_TINT).toFloat()
                v += (1 - v) * PROTECTED_TINT.toFloat()
            }

            else -> {}
        }
        // HSBtoRGB takes the hue's fractional part: a turn past red wraps.
        val rgb = Color.HSBtoRGB(hue + shift, s, v)
        Triple(rgb shr 16 and 0xff, rgb shr 8 and 0xff, rgb and 0xff)
    }
}

private const val MEMBER_ICON_SIZE = 16

/**
 * [this] icon in the middle of a [size]-pixel square: the label icon is 8x8, and the renderer leaves a
 * small icon flush left in the column the others fill, so its dot sat off their centre line.
 */
private fun Icon.centered(size: Int = MEMBER_ICON_SIZE): Icon {
    if (iconWidth >= size && iconHeight >= size) return this
    val image = BufferedImage(size, size, BufferedImage.TYPE_INT_ARGB)
    val g = image.createGraphics()
    try {
        paintIcon(null, g, (size - iconWidth) / 2, (size - iconHeight) / 2)
    } finally {
        g.dispose()
    }
    return ImageIcon(image)
}

private const val BADGE_POINTS = 9

/** [this] icon with [text] in small bold type over its bottom-right corner, haloed to read on any icon. */
private fun Icon.badged(text: String): Icon {
    val w = iconWidth.coerceAtLeast(1)
    val h = iconHeight.coerceAtLeast(1)
    val image = BufferedImage(w, h, BufferedImage.TYPE_INT_ARGB)
    val g = image.createGraphics()
    try {
        paintIcon(null, g, 0, 0)
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON)
        g.font = Font(Font.SANS_SERIF, Font.BOLD, BADGE_POINTS)
        val metrics = g.fontMetrics
        val x = w - metrics.stringWidth(text)
        val y = h - metrics.descent + 1
        val outline = g.font.createGlyphVector(g.fontRenderContext, text).getOutline(x.toFloat(), y.toFloat())
        g.color = Color.WHITE
        g.stroke = BasicStroke(2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND)
        g.draw(outline)
        g.color = Color.BLACK
        g.fill(outline)
    } finally {
        g.dispose()
    }
    return ImageIcon(image)
}

private fun Color.hsb() = Color.RGBtoHSB(red, green, blue, null)

/** [this] colour moved [amount] of the way to [other]. */
private fun Color.mix(other: Color, amount: Double): Color {
    fun channel(a: Int, b: Int) = (a + (b - a) * amount).toInt()
    return Color(channel(red, other.red), channel(green, other.green), channel(blue, other.blue))
}

private enum class Hues(val hue: Float) {
    RED(0f),
    ORANGE(1f / 12),
    YELLOW(1f / 6),
    GREEN(1f / 3),
    CYAN(1f / 2),
    TEAL(7f / 12),
    BLUE(2f / 3),
    MAGENTA(5f / 6),
}

// A plain member is the function icon's own magenta; one whose virtuality no source records is grey.
private val VirtKind.color get() = Memo<VirtKind, _> {
    when (it) {
        VirtKind.NORMAL -> GColor("color.palette.magenta")
        VirtKind.STATIC -> GColor("color.palette.green")
        VirtKind.VIRTUAL -> GColor("color.palette.blue")
    }
}(this)

private val UNKNOWN_COLOR: Color = GColor("color.palette.gray")

// What the program imports from a library, as the Symbol Tree's own external functions are drawn apart.
private val IMPORTED_COLOR: Color = GColor("color.palette.orange")
private const val PRIVATE_SHADE = 0.4
private const val PROTECTED_TINT = 0.45

// An inherited slot: a virtual function's blue, most of the way to grey, its icon paled the same.
private const val INHERITED_MUTE = 0.6
private val inheritedColor: Color get() = VirtKind.VIRTUAL.color.mix(UNKNOWN_COLOR, INHERITED_MUTE)

internal val InheritedSlot.color: Color get() = if (folded) VirtKind.VIRTUAL.color else inheritedColor

/** Its icon's colours ([icon]) for its text: none for the program's own vtable or other ABI object. */
internal val Member.color: Color? get() {
    val hue = when {
        library != null -> IMPORTED_COLOR
        attrs == null -> return null
        else -> attrs.virt?.color ?: UNKNOWN_COLOR
    }
    return when (attrs?.access) {
        Access.PRIVATE -> hue.mix(Color.BLACK, PRIVATE_SHADE)
        Access.PROTECTED -> hue.mix(Color.WHITE, PROTECTED_TINT)
        else -> hue
    }
}

/**
 * Upstream's icon per kind of class: its green class icon turned to the kind's hue, so the shape and
 * shading stay and the hue says the kind. A class whose bases nothing records, with nothing more to
 * say, is the same in grey.
 */
internal enum class ClassKind(
    val label: String,
    /** The same, said of a class derived from the one above it in the inverted tree. */
    val derivedLabel: String,
    /** The hue, in degrees, the class icon's green turns to. */
    private val hue: Float,
) {
    NORMAL("class", "class", GREEN.hue),
    ABSTRACT("abstract class", "abstract class", RED.hue),
    VIRTUAL("virtual base class", "derives virtually", BLUE.hue),
    VIRTUAL_ABSTRACT("virtual abstract base class", "abstract, derives virtually", MAGENTA.hue),
    NESTED("nested class", "nested class", YELLOW.hue),
    ;

    // Lazy: painting a themed icon needs the theme up, which a headless test that never draws skips.
    val icon: Icon by lazy { if (this == NORMAL) CLASS_ICON else CLASS_ICON.hueShifted(GREEN.hue, hue) }
}
