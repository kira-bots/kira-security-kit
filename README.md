# Kira Security Kit (`kira-bots/kira-security-kit`)

Cross-platform Kotlin Multiplatform cryptography, secret storage, SSRF-pinned network egress, biometric/keystore vaults, and OAuth PKCE redirect handling for the **Kira Bot** ecosystem.

---

## 1. Role in the 9-Repository Ecosystem

| Module (Maven Coordinate) | Targets | Responsibility |
| :--- | :--- | :--- |
| `dev.kira.security:security-secrets` | Android, Desktop JVM, iOS | `SecretStore`, `SecretRef`, `InMemorySecretStore`, zeroing byte-array credential contracts |
| `dev.kira.security:security-crypto` | Android, Desktop JVM, iOS | Pure KMP / libsodium primitives: Argon2id KDF, XChaCha20-Poly1305 AEAD, Ed25519 signing/verification, SHA-256, CSPRNG |
| `dev.kira.security:security-net` | Android, Desktop JVM, iOS | `EgressBroker`, `EgressPolicy`, `AddressClassifier` (SSRF IPv4/IPv6 guard), DNS-pinned HTTP transport (plus iOS Swift `NWConnection` pinned bridge hook), `EgressLogSink` |
| `dev.kira.security:security-keystore` | Android, Desktop JVM, iOS | Hardware-backed Keystore / Keychain secret stores + biometric `UserPresenceVault` (`K_presence` never leaves the device) |
| `dev.kira.security:security-oauth-redirect` | Android, Desktop JVM, iOS | Platform-native OAuth PKCE & Universal Link / Custom Tab / ASWebAuthenticationSession redirect brokers |

Sibling repos: `kirabot`, `kira-daemon`, `kira-cdp`, `kira-browser-kit`, `kira-llm-kit`, `kira-mcp-kit`, `kira-agent-core`, `kira-ui-kit`.

---

## 2. Core Security Invariants

1. **Default-Deny SSRF Protection (`EgressBroker`):**
   - Classifies every IPv4/IPv6 address (`LOOPBACK`, `PRIVATE`, `LINK_LOCAL`, `SHARED_CGNAT`, `UNIQUE_LOCAL`, `MULTICAST`, `PUBLIC`) and rejects non-public destinations unless explicitly allowlisted (e.g. user-configured LAN SearXNG/Ollama).
   - Pins resolved IPs on the actual socket/connection (`SwiftPinnedHttpBridge` on iOS, custom DNS resolver on OkHttp) to eliminate DNS rebinding attacks.
2. **Metadata-Only Egress Auditing:**
   - Emits structured `EgressLogEntry` metadata (timestamp, purpose, origin, method, HTTP status, byte counts, denial reason) to `EgressLogSink` — **never** logs request/response bodies, headers, query parameters, or tokens.
3. **Hardware-Bound User Presence (`K_presence`):**
   - Biometric/Keystore presence keys stay strictly on-device (`security-keystore`) and are rejected if ever passed to daemon vault provisioning.
4. **Zero-Knowledge Backup & Push Cryptography:**
   - Shared AEAD and Ed25519 helpers keep KMP app code wire-compatible with Rust `kira-daemon` and pure-Swift `KiraNotificationService`.

---

## 3. Zero-macOS Linux CI & Publishing

- Built, tested, and iOS-klib cross-compiled exclusively on **`ubuntu-24.04`** (`.github/workflows/ci.yml`).
- Tagging `vX.Y.Z` publishes all 5 modules to GitHub Packages (`https://maven.pkg.github.com/kira-bots/kira-security-kit`).
- Consumed by `kirabot` via `kira-security-kit = "0.1.0"` in `gradle/libs.versions.toml`.
