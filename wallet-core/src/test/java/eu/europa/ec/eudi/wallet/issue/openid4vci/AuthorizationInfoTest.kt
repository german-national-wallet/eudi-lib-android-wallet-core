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

package eu.europa.ec.eudi.wallet.issue.openid4vci

import eu.europa.ec.eudi.wallet.issue.openid4vci.reissue.IssuanceMetadata
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class AuthorizationInfoTest {

    private fun metadata(authorizationIssuedAt: Long?, authorizationClaims: JsonObject?) = IssuanceMetadata(
        credentialIssuerId = "https://issuer.example.com",
        credentialConfigurationIdentifier = "eu.europa.ec.eudi.pid_mso_mdoc",
        credentialEndpoint = "https://issuer.example.com/credential",
        tokenEndpoint = "https://auth.example.com/token",
        authorizationServerId = "https://auth.example.com",
        clientId = "wallet-client",
        popKeyAliases = listOf("key-alias-1"),
        accessToken = "at",
        accessTokenType = "DPoP",
        tokenTimestamp = 1800000000L,
        grantType = "authorization_code",
        authorizationIssuedAt = authorizationIssuedAt,
        authorizationClaims = authorizationClaims,
    )

    private val claims = JsonObject(
        mapOf(
            "authorization_expires_in" to JsonPrimitive(63071987L),
            "note" to JsonPrimitive("text"),
        )
    )

    @Test
    fun `the time and the kept claims are read from the stored metadata`() {
        val info = metadata(authorizationIssuedAt = 1700000000L, authorizationClaims = claims).toAuthorizationInfo()

        assertEquals(Instant.ofEpochSecond(1700000000L), info?.issuedAt)
        assertEquals(63071987L, info?.claim<Long>("authorization_expires_in"))
        assertEquals("text", info?.claim<String>("note"))
    }

    @Test
    fun `a claim that was not kept reads as null`() {
        val info = metadata(authorizationIssuedAt = 1700000000L, authorizationClaims = claims).toAuthorizationInfo()

        assertNull(info?.claim<Long>("refresh_token_timeout"))
    }

    @Test
    fun `an authorization without claims still has its time`() {
        val info = metadata(authorizationIssuedAt = 1700000000L, authorizationClaims = null).toAuthorizationInfo()

        assertEquals(Instant.ofEpochSecond(1700000000L), info?.issuedAt)
        assertNull(info?.claim<Long>("authorization_expires_in"))
    }

    @Test
    fun `nothing is known for metadata stored without an authorization time`() {
        assertNull(metadata(authorizationIssuedAt = null, authorizationClaims = null).toAuthorizationInfo())
        // Claims alone are useless without the time they were obtained at, and the token timestamp is not it
        assertNull(metadata(authorizationIssuedAt = null, authorizationClaims = claims).toAuthorizationInfo())
    }
}
