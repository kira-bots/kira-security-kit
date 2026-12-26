package dev.kira.security.common

import java.security.SecureRandom
import kotlin.random.Random
import kotlin.random.asKotlinRandom

actual class SecurityLock actual constructor() {
    private val monitor = Any()

    actual fun <T> withLock(block: () -> T): T = synchronized(monitor) { block() }
}

actual object SecurityRandom {
    actual val random: Random = SecureRandom().asKotlinRandom()
}
