package dev.kira.security.net

/** Typed error hierarchy returned by `security-net` operations ([UrlReader], [EgressBroker]). */
sealed interface NetError {
    val detail: String?

    data class Auth(override val detail: String? = null) : NetError
    data class Quota(override val detail: String? = null) : NetError
    data class RateLimit(val retryAfterMillis: Long? = null, override val detail: String? = null) : NetError
    data class Network(override val detail: String? = null) : NetError
    data class InvalidRequest(override val detail: String? = null) : NetError
    data class Policy(override val detail: String? = null) : NetError
    data class ProviderUnavailable(override val detail: String? = null) : NetError
    data object Cancelled : NetError {
        override val detail: String? = null
    }
    data class Unknown(override val detail: String? = null) : NetError
}

/** Result container returned by [UrlReader] and [EgressBroker.sendWebhook]. */
sealed interface NetOutcome<out T> {
    data class Success<T>(val value: T) : NetOutcome<T>
    data class Failure(val error: NetError) : NetOutcome<Nothing>
}
