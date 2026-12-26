package dev.kira.security.keystore

import dev.kira.security.secrets.SecretRef
import dev.kira.security.secrets.SecretStore
import dev.kira.security.secrets.SecretStoreException
import kotlinx.coroutines.runBlocking
import java.nio.file.Files

/**
 * Runs the contract against this host's real secret service: the login Keychain on macOS, DPAPI on Windows,
 * the Secret Service on Linux. CI sets `kira.keystore.required=true` where a service is provisioned, so a
 * missing service fails there instead of passing vacuously.
 */
class DesktopSecretStoreTest : SecretStoreContract() {
    override val store: SecretStore = run {
        val os = System.getProperty("os.name").lowercase()
        when {
            os.contains("mac") -> MacKeychainSecretStore(service = "dev.kira.secrets.test")
            os.contains("windows") -> WindowsDpapiSecretStore(Files.createTempDirectory("kira-dpapi"))
            else -> LinuxSecretServiceSecretStore(application = "dev.kira.test")
        }
    }

    override val available: Boolean = probe(store)

    private companion object {
        fun probe(store: SecretStore): Boolean = try {
            runBlocking { store.get(SecretRef("probe/none")) }
            true
        } catch (e: SecretStoreException) {
            if (System.getProperty("kira.keystore.required") == "true") throw e
            System.err.println("No secret service on this host, contract skipped: ${e.message}")
            false
        }
    }
}
