package dev.kira.security.keystore

import dev.kira.security.secrets.SecretStore

class KeychainSecretStoreTest : SecretStoreContract() {
    override val store: SecretStore = KeychainSecretStore(service = "dev.kira.secrets.test")
}
