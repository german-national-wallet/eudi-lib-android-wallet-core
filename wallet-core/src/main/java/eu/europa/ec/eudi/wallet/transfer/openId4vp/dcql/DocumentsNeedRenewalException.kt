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

import eu.europa.ec.eudi.wallet.document.DocumentId

/**
 * Returned by [ProcessedDcqlRequest.generateResponse] when the selection contains documents that
 * need renewal ([ProcessedDcqlRequest.documentsNeedingRenewal]); they must be re-issued first.
 *
 * @property documentIds the selected documents that need renewal
 */
class DocumentsNeedRenewalException(
    val documentIds: List<DocumentId>,
) : IllegalStateException("Documents need renewal before presenting: $documentIds")
