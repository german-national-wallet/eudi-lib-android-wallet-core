/*
 * Copyright (c) 2026 European Commission
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package eu.europa.ec.eudi.wallet.issue.openid4vci.reissue

import eu.europa.ec.eudi.openid4vci.AccessToken
import eu.europa.ec.eudi.openid4vci.AuthorizedRequest
import eu.europa.ec.eudi.openid4vci.Grant
import eu.europa.ec.eudi.openid4vci.RefreshToken
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class AuthorizationSnapshotTest {

    private fun authorizedRequest(additionalTokenResponseClaims: String?) = AuthorizedRequest(
        accessToken = AccessToken.DPoP("at", null),
        refreshToken = RefreshToken("rt"),
        credentialIdentifiers = emptyMap(),
        timestamp = Instant.ofEpochSecond(1700000000L),
        authorizationServerDpopNonce = null,
        resourceServerDpopNonce = null,
        grant = Grant.AuthorizationCode,
        additionalTokenResponseClaims = additionalTokenResponseClaims,
    )

    @Test
    fun `the named claims of the token response are kept with the time of the authorization`() {
        val snapshot = AuthorizationSnapshot.of(
            authorizedRequest("""{"authorization_expires_in":63071987,"refresh_token_timeout":63071987}"""),
            setOf("authorization_expires_in"),
        )

        assertEquals(1700000000L, snapshot.issuedAt)
        assertEquals(JsonObject(mapOf("authorization_expires_in" to JsonPrimitive(63071987L))), snapshot.claims)
    }

    @Test
    fun `a claim of any type is kept as it was sent`() {
        val snapshot = AuthorizationSnapshot.of(
            authorizedRequest("""{"a":"text","b":[1,2],"c":{"d":true}}"""),
            setOf("a", "b", "c"),
        )

        assertEquals(setOf("a", "b", "c"), snapshot.claims?.keys)
        assertEquals(JsonPrimitive("text"), snapshot.claims?.get("a"))
    }

    @Test
    fun `there are no claims when none are asked for, sent, or when they are null`() {
        assertNull(AuthorizationSnapshot.of(authorizedRequest("""{"a":1}"""), emptySet()).claims)
        assertNull(AuthorizationSnapshot.of(authorizedRequest(additionalTokenResponseClaims = null), setOf("a")).claims)
        assertNull(AuthorizationSnapshot.of(authorizedRequest("""{"other":1}"""), setOf("a")).claims)
        assertNull(AuthorizationSnapshot.of(authorizedRequest("""{"a":null}"""), setOf("a")).claims)
    }

    @Test
    fun `the time is kept even when there are no claims`() {
        assertEquals(1700000000L, AuthorizationSnapshot.of(authorizedRequest(null), setOf("a")).issuedAt)
    }
}
