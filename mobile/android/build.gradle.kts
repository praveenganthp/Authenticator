plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.android) apply false
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.kotlin.compose) apply false
}

/**
 * Automated architecture & privacy guard enforcing ADR-005 and Non-Negotiable Engineering Rules.
 * Runs as part of `./gradlew verifySecurityArchitecture`.
 */
tasks.register("verifySecurityArchitecture") {
    group = "verification"
    description = "Enforces OTP/network module isolation, banned SDK checks, and Android manifest hardening."

    doLast {
        // 1. Enforce ADR-005: :core-network MUST NEVER depend on :core-otp or :core-storage
        val netProject = project(":core-network")
        val forbiddenModules = setOf(":core-otp", ":core-storage")
        val visited = mutableSetOf<String>()
        val violations = mutableListOf<String>()

        fun inspectProjectDeps(p: org.gradle.api.Project, chain: List<String>) {
            p.configurations
                .filter { it.isCanBeResolved && !it.name.contains("test", ignoreCase = true) }
                .forEach { cfg ->
                    cfg.allDependencies
                        .filterIsInstance<org.gradle.api.artifacts.ProjectDependency>()
                        .forEach { dep ->
                            val depPath = dep.path
                            if (depPath in forbiddenModules) {
                                violations.add("ADR-005 violation: ${chain.joinToString(" -> ")} -> $depPath (via ${cfg.name})")
                            }
                            if (visited.add("${cfg.name}:$depPath")) {
                                inspectProjectDeps(project(depPath), chain + depPath)
                            }
                        }
                }
        }
        inspectProjectDeps(netProject, listOf(":core-network"))

        // 2. Enforce zero advertising / third-party analytics SDKs across all modules
        val bannedGroupPrefixes = listOf(
            "com.google.android.gms:play-services-ads",
            "com.facebook.android",
            "com.appsflyer",
            "com.adjust.sdk",
            "io.branch.sdk",
            "com.amplitude",
            "com.mixpanel",
            "com.segment.analytics",
            "com.google.firebase:firebase-analytics",
        )
        allprojects.forEach { proj ->
            proj.configurations
                .filter { it.isCanBeResolved }
                .forEach { cfg ->
                    cfg.allDependencies.forEach { dep ->
                        val coord = "${dep.group}:${dep.name}"
                        if (bannedGroupPrefixes.any { coord.startsWith(it) }) {
                            violations.add("Privacy rule violation: banned SDK '$coord' in ${proj.path} (${cfg.name})")
                        }
                    }
                }
        }

        // 3. Enforce manifest hardening flags in :app
        val manifestFile = file("app/src/main/AndroidManifest.xml")
        if (!manifestFile.exists()) {
            violations.add("Missing app/src/main/AndroidManifest.xml")
        } else {
            val manifest = manifestFile.readText()
            val requiredFlags = listOf(
                "android:allowBackup=\"false\"",
                "android:fullBackupContent=\"false\"",
                "android:dataExtractionRules=\"@xml/data_extraction_rules\"",
                "android:usesCleartextTraffic=\"false\"",
                "android:networkSecurityConfig=\"@xml/network_security_config\"",
            )
            requiredFlags.forEach { flag ->
                if (!manifest.contains(flag)) {
                    violations.add("Manifest hardening violation: missing '$flag'")
                }
            }
        }

        if (violations.isNotEmpty()) {
            throw GradleException("Security architecture checks FAILED:\n" + violations.joinToString("\n") { " - $it" })
        }
        logger.lifecycle("PASS: verifySecurityArchitecture (ADR-005 isolation, zero banned SDKs, manifest hardening)")
    }
}
