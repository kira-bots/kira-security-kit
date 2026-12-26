package dev.kira.security.common

import kotlin.random.Random

/** A small mutual-exclusion lock usable from common code (JVM monitor, or an atomic spin lock on Native). */
expect class SecurityLock() {
    fun <T> withLock(block: () -> T): T
}

/** Cryptographically secure randomness from the platform. */
expect object SecurityRandom {
    val random: Random
}
