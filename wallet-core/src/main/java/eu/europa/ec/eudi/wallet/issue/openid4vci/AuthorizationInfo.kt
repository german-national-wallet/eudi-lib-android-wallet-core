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
import kotlinx.serialization.DeserializationStrategy
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.serializer
import java.time.Instant

/**
 * The authorization behind the refresh token of an issued document: when it was first obtained and the
 * token response claims kept with it, see [OpenId4VciManager.Config.tokenResponseClaimsToKeep].
 *
 * Documents issued together share one authorization. Neither the time nor the claims change when the
 * tokens are refreshed to issue new credentials.
 *
 * @property issuedAt the point in time the authorization was first obtained
 */
class AuthorizationInfo internal constructor(
    val issuedAt: Instant,
    private val claims: JsonObject,
) {
    /**
     * Reads a kept claim of the token response that obtained the authorization.
     *
     * @param deserializer how to deserialize the claim
     * @param name the name of the claim
     * @return the claim, or null if the response did not contain it or it was not kept
     */
    fun <T> claim(deserializer: DeserializationStrategy<T>, name: String): T? =
        claims[name]
            ?.takeUnless { it is JsonNull }
            ?.let { Json.decodeFromJsonElement(deserializer, it) }

    /**
     * Reads a kept claim of the token response that obtained the authorization.
     *
     * @param name the name of the claim
     * @return the claim, or null if the response did not contain it or it was not kept
     */
    inline fun <reified T> claim(name: String): T? = claim(serializer<T>(), name)

    override fun equals(other: Any?): Boolean =
        other is AuthorizationInfo && issuedAt == other.issuedAt && claims == other.claims

    override fun hashCode(): Int = 31 * issuedAt.hashCode() + claims.hashCode()

    override fun toString(): String = "AuthorizationInfo(issuedAt=$issuedAt)"
}

/**
 * The [AuthorizationInfo] stored with this metadata, or null when it is not known: for metadata
 * stored before the authorization was kept, or when the issuance had no authorization time.
 */
internal fun IssuanceMetadata.toAuthorizationInfo(): AuthorizationInfo? {
    val issuedAt = authorizationIssuedAt?.let(Instant::ofEpochSecond) ?: return null
    return AuthorizationInfo(issuedAt = issuedAt, claims = authorizationClaims ?: JsonObject(emptyMap()))
}
