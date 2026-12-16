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

import eu.europa.ec.eudi.openid4vci.AccessToken
import eu.europa.ec.eudi.openid4vci.AuthorizedRequest
import eu.europa.ec.eudi.openid4vci.AuthorizedTransaction
import eu.europa.ec.eudi.openid4vci.ClientAuthentication
import eu.europa.ec.eudi.openid4vci.CredentialIssuerId
import eu.europa.ec.eudi.openid4vci.DeferredCredentialQueryOutcome
import eu.europa.ec.eudi.openid4vci.DeferredIssuanceContext
import eu.europa.ec.eudi.openid4vci.DeferredIssuerConfig
import eu.europa.ec.eudi.openid4vci.Grant
import eu.europa.ec.eudi.openid4vci.IssuedCredential
import eu.europa.ec.eudi.openid4vci.RefreshToken
import eu.europa.ec.eudi.openid4vci.TransactionId
import eu.europa.ec.eudi.wallet.document.DeferredDocument
import eu.europa.ec.eudi.wallet.document.DocumentManager
import eu.europa.ec.eudi.wallet.document.IssuedDocument
import eu.europa.ec.eudi.wallet.document.Outcome
import eu.europa.ec.eudi.wallet.document.format.SdJwtVcFormat
import eu.europa.ec.eudi.wallet.issue.openid4vci.reissue.AuthorizationSnapshot
import eu.europa.ec.eudi.wallet.issue.openid4vci.reissue.IssuanceMetadata
import eu.europa.ec.eudi.wallet.issue.openid4vci.reissue.StoredDeferredContext
import eu.europa.ec.eudi.wallet.logging.Logger
import io.mockk.Runs
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.robolectric.RobolectricTestRunner
import java.net.URI
import java.time.Clock
import java.time.Instant

@RunWith(RobolectricTestRunner::class)
class DeferredContextAuthorizationSnapshotTest {

    private val claims = JsonObject(mapOf("authorization_expires_in" to JsonPrimitive(63071987L)))

    private fun stored(authorizationIssuedAt: Long?, authorizationClaims: JsonObject?) = StoredDeferredContext(
        credentialIssuerId = "https://issuer.example.com",
        deferredEndpoint = "https://issuer.example.com/deferred",
        tokenEndpoint = "https://auth.example.com/token",
        authorizationServerId = "https://auth.example.com",
        clientId = "wallet-client",
        popKeyAliases = listOf("key-alias-1"),
        transactionId = "transaction-1",
        accessToken = "at",
        accessTokenType = "Bearer",
        authorizationIssuedAt = authorizationIssuedAt,
        authorizationClaims = authorizationClaims,
    )

    private fun restore(dto: StoredDeferredContext) = DeferredContext.fromBytes(
        bytes = Json.encodeToString(dto).toByteArray(Charsets.UTF_8),
        walletKeyManager = mockk(),
        walletInstanceAttestationProvider = null,
    )

    @Test
    fun `the authorization snapshot survives storing and restoring the context`() {
        val restored = restore(stored(authorizationIssuedAt = 1700000000L, authorizationClaims = claims))

        assertEquals(AuthorizationSnapshot(1700000000L, claims), restored.authorizationSnapshot)

        val bytes = restored.toBytes()
        val decoded = Json.decodeFromString<StoredDeferredContext>(String(bytes, Charsets.UTF_8))
        assertEquals(1700000000L, decoded.authorizationIssuedAt)
        assertEquals(claims, decoded.authorizationClaims)
    }

    @Test
    fun `a context stored without an authorization snapshot restores it as null`() {
        val restored = restore(stored(authorizationIssuedAt = null, authorizationClaims = null))

        assertNull(restored.authorizationSnapshot)
    }

    @Test
    fun `the metadata stored when a deferred credential arrives keeps the authorization snapshot`() = runTest {
        val arrived = processArrived(refreshToken = "rt")

        assertEquals(emptyList<Throwable>(), arrived.logged.filterNotNull())
        val metadata = IssuanceMetadata.fromByteArray(
            arrived.storage.getTable(IssuanceMetadata.STORAGE_TABLE_SPEC).get("doc-id")!!.toByteArray()
        )
        assertEquals(1700000000L, metadata.authorizationIssuedAt)
        assertEquals(claims, metadata.authorizationClaims)
        assertEquals(1800000000L, metadata.tokenTimestamp)
        coVerify { arrived.document.setReissuable(true) }
    }

    @Test
    fun `a deferred credential issued without a refresh token is not reissuable`() = runTest {
        val arrived = processArrived(refreshToken = null)

        coVerify { arrived.document.setReissuable(false) }
        coVerify(exactly = 0) { arrived.document.setReissuable(true) }
    }

    @Test
    fun `a deferred credential is reported issued even when recording the flag is cancelled`() = runTest {
        val arrived = processArrived(refreshToken = "rt", recordingFails = CancellationException("cancelled"))

        assertEquals(listOf("doc-id"), arrived.results.map { (it as DeferredIssueResult.DocumentIssued).document.id })
        coVerify(exactly = 0) { arrived.documentManager.deleteDocumentById(any()) }
    }

    private class Arrived(
        val document: IssuedDocument,
        val storage: EphemeralStorage,
        val logged: List<Throwable?>,
        val results: List<DeferredIssueResult>,
        val documentManager: DocumentManager,
    )

    private suspend fun processArrived(refreshToken: String?, recordingFails: Throwable? = null): Arrived {
        // The tokens were refreshed after the authorization, so the request's timestamp is later
        val authorizedRequest = AuthorizedRequest(
            accessToken = AccessToken.Bearer("at", null),
            refreshToken = refreshToken?.let { RefreshToken(it) },
            credentialIdentifiers = emptyMap(),
            timestamp = Instant.ofEpochSecond(1800000000L),
            authorizationServerDpopNonce = null,
            resourceServerDpopNonce = null,
            grant = Grant.AuthorizationCode,
        )
        val issuanceContext = DeferredIssuanceContext(
            config = DeferredIssuerConfig(
                credentialIssuerId = CredentialIssuerId("https://issuer.example.com").getOrThrow(),
                clientAuthentication = ClientAuthentication.None("wallet-client"),
                deferredEndpoint = URI("https://issuer.example.com/deferred").toURL(),
                authorizationServerId = URI("https://auth.example.com").toURL(),
                challengeEndpoint = null,
                tokenEndpoint = URI("https://auth.example.com/token").toURL(),
                requestEncryptionSpec = null,
                responseEncryptionParams = null,
                dPoPConfig = null,
                clock = Clock.systemUTC(),
            ),
            authorizedTransaction = AuthorizedTransaction(authorizedRequest, TransactionId("transaction-1")),
        )
        val deferredContext = DeferredContext(
            issuanceContext = issuanceContext,
            keyAliases = listOf("key-alias-1"),
            clientAttestationPopKeyId = null,
            dPoPKeyAlias = null,
            credentialConfigurationIdentifier = "pid",
            credentialEndpoint = "https://issuer.example.com/credential",
            authorizationSnapshot = AuthorizationSnapshot(issuedAt = 1700000000L, claims = claims),
        )
        val issuedDocument = mockk<IssuedDocument> {
            every { id } returns "doc-id"
            every { name } returns "Test Document"
            every { format } returns SdJwtVcFormat("test.vct")
            if (recordingFails == null) coEvery { setReissuable(any()) } just Runs
            else coEvery { setReissuable(any()) } throws recordingFails
        }
        val documentManager = mockk<DocumentManager>(relaxed = true) {
            every { storeIssuedDocument(any(), any()) } returns Outcome.success(issuedDocument)
        }
        val storage = EphemeralStorage()
        val logged = mutableListOf<Throwable?>()
        val logger = mockk<Logger>(relaxed = true) {
            every { log(any()) } answers {
                logged.add(firstArg<Logger.Record>().thrown?.let { t -> generateSequence(t) { it.cause }.last() })
            }
        }
        val results = mutableListOf<DeferredIssueResult>()
        val outcome = mockk<DeferredCredentialQueryOutcome.Issued> {
            every { credentials } returns listOf(IssuedCredential.string("credential"))
        }

        ProcessDeferredOutcome(
            documentManager = documentManager,
            callback = OpenId4VciManager.OnResult { results.add(it) },
            deferredContext = deferredContext,
            logger = logger,
            issuanceMetadataStorage = storage,
        ).process(mockk<DeferredDocument>(relaxed = true), listOf("key-alias-1"), outcome)

        return Arrived(issuedDocument, storage, logged, results, documentManager)
    }
}
