# kira-security-kit

Standalone Kotlin Multiplatform security toolkit extracted from `kira-bots/kirabot` (`Android`, `Desktop JVM`, `iOS`).

## Modules (`dev.kira.security`)

- `security-secrets`: `SecretRef`, `SecretStore`, `UserPresenceVault`, plus platform `SecurityLock` & CSPRNG (`SecurityRandom`).
- `security-crypto`: XChaCha20-Poly1305, Ed25519, X25519, HKDF, SHA-256, canonical JSON, and Kira Link handshake crypto via `libsodium`.
- `security-net`: SSRF/DNS-rebinding-safe `EgressBroker`, `SsrfGuard`, `DestinationPolicy`, SPKI leaf pinning, `PinnedHttp`, and `UrlReader`.
- `security-keystore`: Platform secret vaults — Android Keystore & BiometricPrompt, Desktop (Linux Secret Service, macOS Keychain, Windows DPAPI, file fallback), and iOS Keychain & LocalAuthentication.
- `security-oauth-redirect`: Cross-platform OAuth browser launch & loopback/HTTPS callback redirect handlers (`OAuthBrowser`, `HttpsCallbackRouter`).

## CI & Publishing

All Android, Desktop JVM, and iOS (`iosArm64`, `iosSimulatorArm64`) `.klib` artifacts compile and publish to GitHub Packages exclusively on `ubuntu-24.04` Linux runners (`kotlin.native.enableKlibsCrossCompilation=true`).
