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

package eu.europa.ec.eudi.wallet.transfer.openId4vp.dcql

import eu.europa.ec.eudi.iso18013.transfer.response.ReaderAuthPolicy
import eu.europa.ec.eudi.iso18013.transfer.response.ResponseResult
import eu.europa.ec.eudi.openid4vp.Client
import eu.europa.ec.eudi.openid4vp.ResolvedRequestObject
import eu.europa.ec.eudi.openid4vp.dcql.ClaimPath
import eu.europa.ec.eudi.openid4vp.dcql.ClaimPathElement
import eu.europa.ec.eudi.openid4vp.dcql.ClaimsQuery
import eu.europa.ec.eudi.openid4vp.dcql.CredentialQuery
import eu.europa.ec.eudi.openid4vp.dcql.Credentials
import eu.europa.ec.eudi.openid4vp.dcql.DCQL
import eu.europa.ec.eudi.openid4vp.dcql.DCQLMetaSdJwtVcExtensions
import eu.europa.ec.eudi.openid4vp.dcql.QueryId
import eu.europa.ec.eudi.wallet.document.DocumentManager
import eu.europa.ec.eudi.wallet.document.IssuedDocument
import eu.europa.ec.eudi.wallet.document.format.DocumentFormat
import eu.europa.ec.eudi.wallet.document.format.SdJwtVcFormat
import eu.europa.ec.eudi.wallet.transfer.openId4vp.OpenId4VpReaderAuth
import eu.europa.ec.eudi.wallet.transfer.openId4vp.OpenId4VpRequest
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.runBlocking
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Test
import org.multipaz.claim.JsonClaim
import org.multipaz.credential.SecureAreaBoundCredential
import org.multipaz.sdjwt.credential.SdJwtVcCredential
import java.net.URI
import java.util.Base64
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

class DcqlRequestProcessorRenewalTest {

    private val vct = "urn:eudi:pid:1"

    @Test
    fun `a document needing renewal is not matched without the predicate`(): Unit = runBlocking {
        val document = document(usable = false, needsRenewal = true)

        val processed = process(document, offerForRenewal = null)

        assertEquals(0, processed.flatMatches().size)
        assertTrue(processed.documentsNeedingRenewal.isEmpty())
        coVerify(exactly = 0) { document.needsRenewal(any()) }
    }

    @Test
    fun `a document needing renewal is matched with its newest credential when offered`(): Unit =
        runBlocking {
            val document = document(usable = false, needsRenewal = true)

            val processed = process(document, offerForRenewal = { true })

            val match = processed.flatMatches().single()
            assertTrue(match.credential === newest)
            assertEquals(setOf(DOCUMENT_ID), processed.documentsNeedingRenewal)
        }

    @Test
    fun `a document needing renewal is dropped when the predicate refuses it`(): Unit = runBlocking {
        val processed = process(document(usable = false, needsRenewal = true), offerForRenewal = { false })

        assertEquals(0, processed.flatMatches().size)
    }

    @Test
    fun `a document without usable credential that does not need renewal is dropped`(): Unit =
        runBlocking {
            val processed = process(document(usable = false, needsRenewal = false), offerForRenewal = { true })

            assertEquals(0, processed.flatMatches().size)
        }

    @Test
    fun `a usable document is matched as before and needs no renewal`(): Unit = runBlocking {
        var asked = false
        val processed = process(document(usable = true, needsRenewal = false)) { asked = true; true }

        assertTrue(processed.flatMatches().single().credential === usable)
        assertTrue(processed.documentsNeedingRenewal.isEmpty())
        assertTrue(!asked)
    }

    @Test
    fun `generateResponse fails for a selection with a document needing renewal`(): Unit =
        runBlocking {
            val processed = process(document(usable = false, needsRenewal = true), offerForRenewal = { true })

            val result = processed.generateResponse(processed.presentmentSelections.first(), emptyMap())

            val failure = assertIs<ResponseResult.Failure>(result)
            val error = assertIs<DocumentsNeedRenewalException>(failure.throwable)
            assertEquals(listOf(processed.documentsNeedingRenewal.single()), error.documentIds)
        }

    private val usable = credential()
    private val newest = credential()

    private fun credential(): SecureAreaBoundCredential {
        val credential = mockk<SecureAreaBoundCredential>(moreInterfaces = arrayOf(SdJwtVcCredential::class))
        coEvery { credential.getClaims(documentTypeRepository = null) } returns listOf(
            JsonClaim(
                displayName = "family_name",
                attribute = null,
                vct = vct,
                claimPath = JsonArray(listOf(JsonPrimitive("family_name"))),
                value = JsonPrimitive("Doe"),
            )
        )
        every { (credential as SdJwtVcCredential).issuerProvidedData } returns
            ByteString(sdJwtWithCnf().toByteArray())
        every { credential.document } returns mockk { every { identifier } returns DOCUMENT_ID }
        return credential
    }

    private fun document(usable: Boolean, needsRenewal: Boolean): IssuedDocument = mockk {
        every { id } returns DOCUMENT_ID
        every { format } returns SdJwtVcFormat(vct) as DocumentFormat
        coEvery { findCredential(now = any()) } returns if (usable) this@DcqlRequestProcessorRenewalTest.usable else null
        coEvery { needsRenewal(any()) } returns needsRenewal
        coEvery { findNewestCredential() } returns newest
    }

    private suspend fun process(
        document: IssuedDocument,
        offerForRenewal: ((IssuedDocument) -> Boolean)?,
    ): ProcessedDcqlRequest {
        val documentManager = mockk<DocumentManager> {
            every { getDocuments(predicate = any()) } returns listOf(document)
            every { getDocuments(predicate = null) } returns listOf(document)
        }
        val processor = DcqlRequestProcessor(
            documentManager,
            readerTrustStore = null,
            readerAuthPolicy = ReaderAuthPolicy.DoNotEnforce,
            offerForRenewal = offerForRenewal,
        )
        return assertIs<ProcessedDcqlRequest>(processor.process(request()))
    }

    private fun request(): OpenId4VpRequest {
        val dcql = DCQL(
            credentials = Credentials(
                listOf(
                    CredentialQuery.sdJwtVc(
                        id = QueryId("query_0"),
                        sdJwtVcMeta = DCQLMetaSdJwtVcExtensions(vctValues = listOf(vct)),
                        claims = listOf(
                            ClaimsQuery.sdJwtVc(
                                path = ClaimPath(listOf(ClaimPathElement.Claim("family_name"))),
                            ),
                        ),
                    ),
                ),
            ),
            credentialSets = null,
        )
        val resolved = mockk<ResolvedRequestObject> {
            every { query } returns dcql
            every { transactionData } returns null
            every { client } returns Client.RedirectUri(URI.create("https://verifier.example"))
        }
        return mockk {
            every { resolvedRequestObject } returns resolved
            every { readerAuthentication } returns OpenId4VpReaderAuth.Absent
        }
    }

    private fun sdJwtWithCnf(): String {
        val encoder = Base64.getUrlEncoder().withoutPadding()
        val zero = encoder.encodeToString(ByteArray(32))
        val header = encoder.encodeToString("""{"alg":"ES256","typ":"vc+sd-jwt"}""".toByteArray())
        val body = encoder.encodeToString(
            """{"iss":"https://issuer.example","cnf":{"jwk":{"kty":"EC","crv":"P-256","x":"$zero","y":"$zero"}}}"""
                .toByteArray()
        )
        return "$header.$body.placeholder~"
    }

    private fun ProcessedDcqlRequest.flatMatches() =
        presentmentData.credentialSets
            .flatMap { it.options }
            .flatMap { it.members }
            .flatMap { it.matches }

    private companion object {
        const val DOCUMENT_ID = "pid-document"
    }
}
