package dev.kira.security.net

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class ErrorsTest {
    @Test fun timeoutCancellationExceptionMapsToNetworkTimeoutNotCancelled() = runTest {
        val timeoutEx = try {
            withTimeout(1) { delay(10_000) }
            error("expected TimeoutCancellationException")
        } catch (e: TimeoutCancellationException) {
            e
        }

        val err = timeoutEx.toNetError()
        val network = assertIs<NetError.Network>(err)
        assertTrue(network.detail.orEmpty().lowercase().contains("timed out"), network.detail)
        assertTrue(isTransientNetworkFailure(network))

        val wrapped = RuntimeException("outer failure", timeoutEx).toNetError()
        assertIs<NetError.Network>(wrapped)
    }

    @Test fun plainCancellationExceptionStillMapsToCancelled() {
        val err = CancellationException("user cancelled").toNetError()
        assertIs<NetError.Cancelled>(err)
        assertFalse(isTransientNetworkFailure(err))
    }

    @Test fun sanitizeErrorDetailRedactsQueryUserinfoAndBearerTokens() {
        val err = IOException(
            "request failed for https://user:pass@api.example.com/v1?q=hidden Authorization: Bearer top-secret",
        ).toNetError()
        val network = assertIs<NetError.Network>(err)
        val detail = network.detail.orEmpty()
        assertFalse("user:pass" in detail, detail)
        assertFalse("hidden" in detail, detail)
        assertFalse("top-secret" in detail, detail)
        assertTrue("://<redacted>@" in detail, detail)
        assertTrue("?<redacted>" in detail, detail)
        assertTrue("Bearer <redacted>" in detail, detail)
    }
}
