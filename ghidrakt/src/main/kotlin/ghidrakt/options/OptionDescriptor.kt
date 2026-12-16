@file:UsesShims

package ghidrakt.options
import docking.widgets.filechooser.GhidraFileChooserMode
import docking.widgets.filechooser.GhidraFileChooserPanel
import ghidra.app.util.AddressFactoryService
import ghidra.app.util.Option
import ghidra.app.util.OptionException
import ghidra.app.util.importer.options.BooleanOption
import ghidra.app.util.importer.options.IntegerOption
import ghidra.app.util.importer.options.StringOption
import ghidra.framework.options.OptionType
import ghidra.framework.options.Options
import ghidra.program.model.listing.Program
import ghidrakt.*
import ghidrakt.compat.*
import java.awt.Component
import java.beans.PropertyEditor
import java.util.function.Supplier
import kotlin.properties.PropertyDelegateProvider
import kotlin.reflect.KProperty

/**
 * One declaration — name, description, default, and how the value crosses each API boundary — for an
 * option Ghidra otherwise makes you spell three times: to register it, to read it, to write it.
 *
 * Two unrelated APIs are in play. Analyzers and program info use [Options] (string-keyed, typed
 * getters); exporters take a list of [Option], a different class that carries its own value.
 * [asOption]/[read] are that second boundary.
 */
abstract class OptionDescriptor<T : Any>(val name: String, val desc: String, val default: T) :
    PropertyDelegateProvider<OptionDescriptor.Container, OptionDescriptor<T>.Holder> {
    abstract fun get(options: Options): T
    abstract fun set(options: Options, value: T)
    abstract fun read(option: Option): T
    open fun register(options: Options) = options.registerOption(
        name,
        default,
        null,
        desc,
    )

    inner class Holder {
        private var value = default
        fun get() = value.asOption()
        fun set(edited: Option) {
            value = read(edited)
        }
        fun read(options: Options) {
            value = options[option]
        }
        fun write(options: Options) {
            options[option] = value
        }

        val option get() = this@OptionDescriptor
        operator fun getValue(thisRef: Any?, property: KProperty<*>) = value
        operator fun setValue(thisRef: Any?, property: KProperty<*>, new: T) {
            value = new
        }
    }

    interface Container {
        fun <T : Any> bind(option: OptionDescriptor<T>): OptionDescriptor<T>.Holder
    }

    /**
     * This option carrying [this], in the form an exporter hands the dialog. Per subclass rather
     * than one untyped default: since 12.2 an [Option] is built as the subclass matching its value
     * type, and there is none for an arbitrary value.
     */
    abstract fun T.asOption(): Option
    override operator fun provideDelegate(thisRef: Container, property: KProperty<*>) = thisRef.bind(this)
}

private fun OptionDescriptor<*>.invalid(option: Option) =
    OptionException("Invalid value for option $name: ${option.value}")
operator fun <T : Any> Options.get(o: OptionDescriptor<T>) = o.get(this)
operator fun <T : Any> Options.set(o: OptionDescriptor<T>, value: T) = o.set(this, value)

/**
 * [cat] defaults to the program-info bucket, where the done-flags live; an analyzer option is in
 * `ANALYSIS_PROPERTIES → <analyzer name>` and reading it from the default here would silently answer
 * with the option's default instead. [ghistabs.importer.ImportOptions] takes that bucket once, in its constructor.
 */
operator fun <T : Any> Program.get(o: OptionDescriptor<T>, cat: String = Program.PROGRAM_INFO) = getOptions(cat)[o]

/** Opens its own transaction, and nests inside an open one — the outermost governs the commit. */
operator fun <T : Any> Program.set(o: OptionDescriptor<T>, cat: String = Program.PROGRAM_INFO, value: T) =
    runTransaction("Stabs: set ${o.name} option") {
        getOptions(cat)[o] = value
    }

/** Whether the analyzer called [name] is on in this program's analysis options. */
fun Program.isAnalyzerEnabled(name: String) = getOptions(Program.ANALYSIS_PROPERTIES).getBoolean(name, true)
fun Program.setAnalyzerEnabled(analyzer: String, value: Boolean = true) {
    getOptions(Program.ANALYSIS_PROPERTIES).setBoolean(analyzer, value)
}
fun Program.analyzerOptions(analyzer: String): Options = getOptions(Program.ANALYSIS_PROPERTIES).getOptions(analyzer)
fun Options.register(vararg which: OptionDescriptor<*>) = which.forEach { it.register(this) }

class BoolOption(name: String, desc: String, default: Boolean) : OptionDescriptor<Boolean>(name, desc, default) {
    override fun get(options: Options) = options.getBoolean(name, default)
    override fun set(options: Options, value: Boolean) = options.setBoolean(name, value)
    override fun read(option: Option) = option.value as? Boolean ?: throw invalid(option)
    override fun Boolean.asOption(): Option = BooleanOption(name, this, null, null, null, false, desc)
}

class IntOption(name: String, desc: String, default: Int) : OptionDescriptor<Int>(name, desc, default) {
    override fun get(options: Options) = options.getInt(name, default)
    override fun set(options: Options, value: Int) = options.setInt(name, value)
    override fun read(option: Option) = option.value as? Int ?: throw invalid(option)
    override fun Int.asOption(): Option = IntegerOption(name, this, null, null, null, false, desc)
}

class EnumOption<T : Enum<T>>(name: String, desc: String, default: T) : OptionDescriptor<T>(name, desc, default) {
    override fun get(options: Options): T = options.getEnum(name, default)
    override fun set(options: Options, value: T) = options.setEnum(name, value)

    /**
     * By constant name: 12.2 builds an [Option] as the subclass matching its value type and has none
     * for an enum, so a string is what the exporter dialog can carry either way. The enum's own
     * class comes off the default — the type parameter is erased by now, and `javaClass` would be the
     * anonymous subclass for a constant with a body.
     */
    override fun read(option: Option): T =
        default.declaringJavaClass.enumConstants.firstOrNull { it.name == option.value } ?: throw invalid(option)

    override fun T.asOption(): Option = StringOption(this@EnumOption.name, name, null, null, null, false, desc)
}

class SerializedOption<T : Any>(
    name: String,
    desc: String,
    default: T,
    val defaultString: String,
    val fromString: (String) -> T,
    val serialize: (T) -> String,
    val editor: Supplier<PropertyEditor>,
) : OptionDescriptor<T>(name, desc, default) {
    override fun get(options: Options): T = fromString(options.getString(name, defaultString))
    override fun set(options: Options, value: T) = options.setString(name, serialize(value))
    override fun read(option: Option): T = fromString(option.value as? String ?: throw invalid(option))
    override fun T.asOption(): Option = StringOption(name, serialize(this), null, null, null, false, desc)
    override fun register(options: Options) = options.registerOption(
        name,
        OptionType.STRING_TYPE,
        defaultString,
        null,
        desc,
        editor,
    )
}

/**
 * A single directory. Exported as an [DirectoryOption.Opt] so it renders as a directories-only
 * chooser — the export dialog's own browse button is `FILES_ONLY` and out of reach.
 */
class DirectoryOption(name: String, desc: String) : OptionDescriptor<String>(name, desc, "") {
    override fun get(options: Options): String = options.getString(name, default)
    override fun set(options: Options, value: String) = options.setString(name, value)
    override fun read(option: Option) = (option.value as? String).orEmpty().trim()
    override fun String.asOption() = Opt(this)

    /**
     * The [Option] behind [DirectoryOption]: the component holds the value and [getValue] reads it
     * back out, the shape [ghidra.app.util.exporter.IntelHexExporter]'s record-size option uses. Built on
     * first display rather than in the constructor, so a headless export never touches Swing.
     */
    inner class Opt(private val initial: String) : StringOption(name, initial, null, null, null, false, desc) {
        private var panel: GhidraFileChooserPanel? = null

        override fun getCustomEditorComponent(addressFactoryService: AddressFactoryService?): Component =
            panel ?: GhidraFileChooserPanel(
                name,
                "Stabs.LastExportDirectory",
                initial,
                false,
                GhidraFileChooserPanel.OUTPUT_MODE,
            ).apply { setFileSelectionMode(GhidraFileChooserMode.DIRECTORIES_ONLY) }.also { panel = it }

        override fun getValue(): String = panel?.fileName?.trim() ?: initial
        override fun copy(): StringOption = Opt(value)
    }
}

open class OptionContainer :
    ArrayList<OptionDescriptor<*>.Holder>(),
    OptionDescriptor.Container {
    override fun <T : Any> bind(option: OptionDescriptor<T>): OptionDescriptor<T>.Holder = option.Holder().also {
        this += it
    }

    /** Takes the dialog's edits back. An unknown name is a wiring bug, not user input. */
    fun export() = map { it.get() }
    fun import(options: List<Option>) = options.forEach { edited ->
        firstOrNull { it.option.name == edited.name }?.set(edited)
            ?: throw OptionException("Unknown option: ${edited.name}")
    }

    fun import(options: Options) = this.forEach { it.read(options) }
    fun exportTo(options: Options) = this.forEach { it.write(options) }
}
