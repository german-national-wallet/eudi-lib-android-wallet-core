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

import eu.europa.ec.eudi.openid4vci.AuthorizedRequest
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

/**
 * The authorization behind a refresh token as it was when it was first obtained: its time and the token
 * response claims that were asked to be kept.
 *
 * It is taken from the [AuthorizedRequest] returned by the authorization, before any token refresh, because
 * a refresh replaces both [AuthorizedRequest.timestamp] and the claims of its token response. A re-issuance
 * that only refreshes the tokens keeps the snapshot of the document it replaces, see
 * [IssuanceMetadata.authorizationIssuedAt].
 *
 * @property issuedAt epoch seconds when the authorization was obtained, or null if unknown
 * @property claims the kept claims of the token response of the authorization, or null if there were none
 */
internal data class AuthorizationSnapshot(
    val issuedAt: Long?,
    val claims: JsonObject?,
) {
    companion object {
        /**
         * The snapshot of the authorization that returned [authorizedRequest], with the claims called
         * [claimNames] that its token response contained. A claim that cannot be read counts as not sent,
         * so it cannot stop an issuance.
         */
        fun of(authorizedRequest: AuthorizedRequest, claimNames: Set<String>) = AuthorizationSnapshot(
            issuedAt = authorizedRequest.timestamp.epochSecond,
            claims = claimNames
                .mapNotNull { name ->
                    runCatching { authorizedRequest.tokenResponseClaim(JsonElement.serializer(), name) }
                        .getOrNull()
                        ?.let { name to it }
                }
                .toMap()
                .takeIf { it.isNotEmpty() }
                ?.let(::JsonObject),
        )
    }
}
