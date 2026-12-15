import ghistabs.build.registerHeadlessTest
import ghistabs.build.sourceSets

// Run the integration tests per binary × mode
registerHeadlessTest(
    "integrationTest",
    "Real-binary assertion tests against binary fixtures (@Tag(\"integration\"))",
    tag = "integration",
    narrowGeneratedClasses = true,
) {
    finalizedBy(auditTests)
    // Each mode's counters, for WriteBaselinesAuditTest: one an earlier run left would be merged into this run's.
    val observed = layout.buildDirectory.dir("test-output/observed-counters").get().asFile
    doFirst { observed.deleteRecursively() }
}

// Imports a real fixture against exactly what we ship: serializers get reached from class
// initializers, so a missing `-json` fails in the GUI while every ordinary test passes.
registerHeadlessTest(
    "noSerializationTest",
    "Import a fixture with kotlinx-serialization-json off the classpath (guards `compileOnly`)",
    tag = "integration",
) {
    classpath = classpath.filter { !it.name.startsWith("kotlinx-serialization-json") }
    filter { includeTestsMatching("ghistabs.integration.AoutStabsIntegrationTest") }
}

// Own task, not `integrationTest --tests`: Gradle ANDs that with the generated-class filter, which
// selects nothing and still reports SUCCESS.
registerHeadlessTest(
    "noReturnTest",
    "Non-returning roster for one fixture (-Pfixture=<file>; add -PdisableAnalyzers=reachability for before)",
    tag = "integration",
) { filter { includeTestsMatching("ghistabs.integration.NoReturnFixtureIntegrationTest") } }

// The C++ scorecards' truths: ghicpp scores against them, but only this project has the stabs importer to make
// them. Checks the committed ones still come out the same; -PregenerateTruth=true writes them instead.
registerHeadlessTest(
    "scorecardTruth",
    "Make each C++ scorecard truth again and check it against the committed one (@Tag(\"truth\"))",
    tag = "truth",
)

// Diagnostic generators, split out of integrationTest so they don't run in CI.
registerHeadlessTest(
    "probes",
    "Run @Tag(\"probe\") diagnostic dumps (not part of integrationTest)",
    tag = "probe",
)

// Reads the dumps integrationTest wrote, so it must run after it — and needs no headless config.
val auditTests = tasks.register<Test>("auditTests") {
    description = "Corpus-level audits over the dumps integrationTest wrote"
    useJUnitPlatform { includeTags("audit") }
    // Which modes the run it audits covered — an audit over mode-gated assertions can only read a
    // run that exercised them (see ExpectedToFailAuditTest).
    systemProperty("modeFilter", providers.gradleProperty("mode").getOrElse(""))
    // WriteBaselinesAuditTest rewrites the committed baselines instead of writing shifted ones.
    systemProperty("regenerateBaselines", providers.gradleProperty("regenerateBaselines").getOrElse(""))
    testClassesDirs = sourceSets["test"].output.classesDirs
    classpath = sourceSets["test"].runtimeClasspath
    outputs.upToDateWhen { false }
    testLogging { events("passed", "skipped", "failed") }
}
