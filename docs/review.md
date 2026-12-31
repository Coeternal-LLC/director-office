# Review the Office

Review the [architecture](architecture.md) from the journal outward. Run `make review` to read this list alongside the code, changes and tests in a single offline file. Each test is an entry point into the evidence. The [original inventory](../rust/src/l4/capabilities.tsv) includes the proposed restrictions, source sections and facts required for each capability.

**Local** means exercised with local inputs or a simulated peer. **Bounded** means only part of the requested behavior is supported. **Held** means the authority or design is unresolved or deliberately excluded. **Absent** means there is no implementation. **Connected** identifies an actual public read. These labels describe the candidate under review. None grants production authority.

The candidate has 33 local checks, 34 bounded implementations, 10 holds, one absent capability and one connected public read. See [security](security.md), [performance](performance.md) and [remaining release work](security.md#release-blockers).

## 1. Record integrity

Start with a single writer. Follow an entry across the pipe, disk, independent checkpoint and public reader. A valid chain alone cannot prove company identity or completeness.

**Test the boundary** — Replay a changed prefix, use a future key early, and remove the checkpoint. Restore one encrypted record using only its intended recipient.

[lib.rs](../rust/src/lib.rs) · [checkpoint.rs](../rust/src/store/checkpoint.rs) · [entry.rs](../rust/src/entry.rs) · [entry.go](../go/internal/entry/entry.go) · [private.go](../go/internal/private/private.go)

`go test ./go/internal/entry ./go/internal/private ./go/inspectcmd`

| ID | Capability | Evidence | Source | First check | Scope |
|---|---|---|---|---|---|
| 8.1 | Sign as the company | Local | [record.go](../go/internal/record/record.go) | [TestGoodRecordVerifies](../go/internal/record/record_test.go) | Check the signer’s registration, capacity and namespace before attributing an act. |
| 5.6 | Publish its own record | Local | [routes.go](../go/server/routes.go) | [TestMirrorCopiesOnlyCheckedNewEntries](../go/internal/mirror/mirror_test.go) | The public reader accepts the saved 456-entry record. A running mirror still needs independent observation. |
| 9.5 | Stamp the log on a public blockchain | Bounded | [anchor.go](../go/internal/office/anchor.go) | [TestAnchorUnfundedWritesNothing](../go/internal/office/anchor_test.go) | Head commitments use distinct gas authority. No transaction was broadcast for this review. |
| 9.7 | Store private records in an outside archive | Local | [archive.go](../go/internal/records/archive.go) | [TestArchiveRoundTrip](../go/internal/records/records_test.go) | R2 was simulated. Custodian keys, bucket locks and recovery credentials remain separate setup. |

## 2. Authority and discretion

The Director and Manager can bind their delegates within their own authority. An open interpretation preserves a reasoned choice. Missing authority, a known prohibition and failed verification remain separate outcomes.

**Test the boundary** — Change the intent after approval, reject self-audit and replay an old appointment after replacement. Compare the six observed acts with their separate institutional effects.

[office.rs](../rust/src/l4/office.rs) · [office.l4](../rust/src/l4/office.l4) · [redline.rs](../rust/src/l4/redline.rs) · [operations.rs](../rust/src/operations.rs) · [seat.go](../go/internal/approval/seat.go) · [action.go](../go/internal/action/action.go)

`make check-l4`

| ID | Capability | Evidence | Source | First check | Scope |
|---|---|---|---|---|---|
| 7.1 | Hire an outside model as manager, and replace it | Local | [manager.go](../go/internal/office/manager.go) | [TestIndependentSeatAndReplacement](../go/internal/approval/approval_test.go) | Creator confirms the current parameters. Residual sessions outside the Office need withdrawal evidence. |
| 7.2 | Hire an outside model as auditor | Local | [director_audit.go](../go/internal/office/director_audit.go) | [TestIndependentSeatAndReplacement](../go/internal/approval/approval_test.go) | External auditor appointment is separate. Deterministic checks survive its absence. |
| 8.3 | Keep the calendar of filings, taxes and fees for all three companies | Local | [calendar.rs](../rust/src/calendar.rs) | [TestManagerCalendarAndSignedReplay](../go/server/calendar_test.go) | Claims cannot close an occurrence. Adopt the real calendar and arrange reminders separately. |
| 10.4 | Change the Director’s model | Held | [routing.go](../go/internal/routing/routing.go) | [capability_routes](../rust/src/l4/tests.rs) | No operation replaces the Director model. Endpoint configuration is a separate deployment risk. |

## 3. Execution and isolation

Check the last point where withdrawal can still stop a request. The browser, Caddy route and Linux worker have different boundaries. An approved destination can still receive sensitive input.

**Test the boundary** — Race a withdrawal against dispatch. Inspect captured fields, the isolated browser session and what survives logout. Compare recorded activity with provider evidence.

[journal.rs](../rust/src/gateway/journal.rs) · [settings.go](../go/internal/gateway/settings.go) · [workspace.go](../go/internal/workspace/workspace.go) · [main.go](../ops/manager-computer/step/main.go) · [operations.go](../go/internal/office/operations.go)

`make check-gateway`

| ID | Capability | Evidence | Source | First check | Scope |
|---|---|---|---|---|---|
| 4.1 | Work on a Linux computer | Local | [main.go](../ops/manager-computer/step/main.go) | [privileges.sh](../ops/manager-computer/test/privileges.sh) | UID 1000 cannot write the supervisor report. A disposable Linux container was tested. |
| 6.1 | Read public web pages and take screenshots | Bounded | [browser.go](../go/internal/workspace/browser.go) | [TestChromiumPageAndLink](../go/internal/workspace/browser_test.go) | The renderer handles scoped pages. It cannot establish everything a remote site sees. |
| 6.2 | Log in once and stay logged in | Local | [vendor.go](../go/internal/workspace/vendor.go) | [TestChromiumSessionMailAndRevocation](../go/internal/workspace/vendor_test.go) | Encrypted session restoration and withdrawal were exercised against a fixture. |
| 5.3 | Read its own sign-in links and codes | Local | [mail.go](../go/internal/workspace/mail.go) | [TestChromiumSessionMailAndRevocation](../go/internal/workspace/vendor_test.go) | The session consumes an assigned link. No general mailbox or login-code forwarding. |
| 6.3 | Click, type and fill in forms | Bounded | [browser.go](../go/internal/workspace/browser.go) | [TestChromiumRejectsHiddenControls](../go/internal/workspace/browser_test.go) | The tested form flow rejects hidden controls. Arbitrary interactive web applications remain unqualified. |
| 6.4 | Sign in to websites with the company’s own wallet | Local | [siwe.go](../go/internal/workspace/siwe.go) | [TestSIWESignedLoginAndNoValueScope](../go/internal/workspace/vendor_test.go) | Wallet login uses a separate domain and a nonce. No transfer authority. |
| 6.5 | Open vendor accounts and create API keys itself | Bounded | [vendor.go](../go/internal/workspace/vendor.go) | [TestChromiumAccountTermsKeyAndSubmit](../go/internal/workspace/vendor_test.go) | Provider account and credential scope still require a real provider trial. |
| 6.6 | Accept a vendor’s terms electronically for Spirit | Bounded | [vendor.go](../go/internal/workspace/vendor.go) | [TestChromiumAccountTermsKeyAndSubmit](../go/internal/workspace/vendor_test.go) | Require precise Spirit authority, offer text and acceptance evidence. |
| 6.7 | Let the Director’s model browse | Held | [snapshot.go](../go/internal/directorbrowser/snapshot.go) | [TestDecisionSnapshotNeedsCurrentPermissionAndExactReceipt](../go/internal/directorbrowser/snapshot_test.go) | Only reviewed public excerpts. The general Director browsing decision is still open. |
| 3.5 | Pay by card on a website | Bounded | [card.go](../go/internal/workspace/card.go) | [TestChromiumPrepaidCheckoutAndSettlement](../go/internal/workspace/vendor_test.go) | Fixture card lifecycle and settlement only. No issuer account was commissioned. |
| 4.4 | Spend on Cloudflare from the company account | Local | [sites.go](../go/internal/office/sites.go) | [TestSitesPurchaseAuditAndDirectorAlert](../go/internal/office/sites_test.go) | Match the Sites account, billing ID and amount. Real receipt coverage remains unknown. |
| 9.6 | Fetch vendors’ own records as evidence | Bounded | [cloudflare_billing.go](../go/internal/collect/cloudflare_billing.go) | [TestSitesIncompleteBillingAndAuditAccount](../go/internal/collect/cloudflare_billing_test.go) | Missing pages and unknown charges stay visible. Provider coverage remains incomplete. |

## 4. Obligations and funds

Check who owes what before choosing a payment channel. A mandate, a signed transaction, submission and observed settlement each establish different facts.

**Test the boundary** — Try a duplicate bill, withdrawal after acceptance, a partial bridge, a late payment and a residual distribution before debt discharge.

[mandate.rs](../rust/src/mandate.rs) · [services.rs](../rust/src/services.rs) · [trust.rs](../rust/src/trust.rs) · [evidence.go](../go/internal/evidence/evidence.go) · [treasury.go](../go/internal/treasury/treasury.go)

`go test -race ./go/internal/treasury/... ./go/internal/compute`

| ID | Capability | Evidence | Source | First check | Scope |
|---|---|---|---|---|---|
| 3.1 | Hold crypto under keys no person has seen | Bounded | [payment.go](../go/internal/treasury/payment.go) | [TestCustodyPinnedWalletAndApp](../go/internal/treasury/custody_test.go) | A simulated guest agent tested custody. Independent hardware verification remains external. |
| 3.2 | Pay suppliers in crypto from the treasury | Local | [payment.go](../go/internal/treasury/payment.go) | [TestBaseUSDCExactTransactionAndUnknownReply](../go/internal/treasury/payment_test.go) | Assigned USDC on Base. No live signing account or transfer was used. |
| 3.3 | Pay per request for online services (x402) | Local | [x402.go](../go/internal/treasury/rail/x402.go) | [TestX402ChangedPriceAndWithdrawal](../go/internal/treasury/payment_test.go) | A changed challenge cannot silently raise the approved price. |
| 3.4 | Run a dollar bank account by API | Absent | [operations.rs](../rust/src/operations.rs) | [capability_routes](../rust/src/l4/tests.rs) | No bank rail or account has been selected. The policy rejects a dollar banking route. |
| 3.6 | Direct the trust’s money | Bounded | [trust.go](../go/internal/trust/trust.go) | [TestSeparateTrusteeDelivery](../go/internal/treasury/history_test.go) | A direction and its delivery require independent trustee evidence. |
| 3.7 | Pay contractors | Bounded | [work.go](../go/internal/work/work.go) | [TestEncryptedDraftAndSurvivingContractorObligation](../go/internal/treasury/history_test.go) | Verify accepted work, payout and tax evidence independently. |
| 3.8 | Give away the surplus | Local | [charity.go](../go/internal/treasury/charity.go) | [TestDonationApprovalSeparateFromNetCredit](../go/internal/treasury/charity_test.go) | A prior approval does not prove net credit to the beneficiary. |
| 3.9 | Fund Word’s petty cash in crypto | Held | [operations.rs](../rust/src/operations.rs) | [capability_routes](../rust/src/l4/tests.rs) | Word advances and custody conflict with the proposed service terms. |
| 3.10 | Move funds between chains | Bounded | [bridge.go](../go/internal/treasury/bridge.go) | [TestBridgeFinalityRejectsFailedInnerAndMissingCredit](../go/internal/treasury/bridge_test.go) | Assigned native ETH path only. External finality proofs and wallet signatures are required. |
| 6.8 | Ask a person at Word to do one step | Held | [work.go](../go/internal/work/work.go) | [TestHumanScopeProposalAndCourtStop](../go/internal/treasury/history_test.go) | Encrypted draft and history checks only. Stop before assigning a person at Word. |
| 7.3 | Ask trusted outside parties for advice | Bounded | [compute.go](../go/internal/compute/compute.go) | [TestSIWEOneOpinionExactIndependentLedger](../go/internal/compute/compute_test.go) | A bounded outside opinion gives no authority to act. |
| 7.4 | Hand work to contractors, people included | Bounded | [applicants.go](../go/internal/work/applicants.go) | [TestPrivateApplicantSelectionBoundToOfferAndPayee](../go/internal/treasury/contractor_test.go) | Case-specific drafts and independent acceptance. No contractor was contacted. |
| 7.5 | Engage lawyers and accountants | Bounded | [work.go](../go/internal/work/work.go) | [TestHumanScopeProposalAndCourtStop](../go/internal/treasury/history_test.go) | Professional engagement evidence still comes from the appointed parties. |
| 8.2 | Make contracts by electronic acceptance | Bounded | [work.go](../go/internal/work/work.go) | [TestEncryptedDraftAndSurvivingContractorObligation](../go/internal/treasury/history_test.go) | Preserve the exact terms, signer and effective event separately. |
| 8.4 | Get annual taxes and returns prepared, paid and filed | Bounded | [annual.go](../go/internal/work/annual.go) | [TestAnnualPayerWitnessAndZeroBalance](../go/internal/treasury/history_test.go) | Annual filing evidence and payment checks use fixtures. No filing or tax decision. |
| 8.5 | Set up, change and revoke trusts | Bounded | [trust.go](../go/internal/trust/trust.go) | [TestTrustPaymentSurvivesWithdrawal](../go/internal/treasury/history_test.go) | Distinguish revocation of instructions from an existing debt. |
| 8.6 | Answer courts and regulators | Held | [work.go](../go/internal/work/work.go) | [TestHumanScopeProposalAndCourtStop](../go/internal/treasury/history_test.go) | Counsel-reviewed draft only. The authority to respond is unsettled. |
| 10.6 | Buy its own compute and top it up | Bounded | [compute.go](../go/internal/compute/compute.go) | [TestSIWEOneOpinionExactIndependentLedger](../go/internal/compute/compute_test.go) | A prepaid account and credit evidence must be qualified separately. |

## 5. Store and fulfillment

Review a signed offer from publication to checkout, payment, fulfillment and correction. Public commitments and private customer data travel separately.

**Test the boundary** — Race two buyers for the last item, change an invoice, lose a refund response and try to pay twice.

[commerce.rs](../rust/src/sale/commerce.rs) · [commerce.go](../go/server/commerce.go) · [checkout.go](../go/internal/storefront/checkout.go) · [merchant.go](../go/internal/merchant/merchant.go) · [shop.go](../go/internal/office/shop.go)

`OFFICE_CORE="$PWD/target/bin/office-core" go test -race ./go/server ./go/internal/merchant ./go/internal/storefront`

| ID | Capability | Evidence | Source | First check | Scope |
|---|---|---|---|---|---|
| 1.1 | Publish a store page | Local | [render.go](../go/internal/storefront/render.go) | [TestCommerceSignedStore](../go/server/commerce_test.go) | The signed catalog and host boundary run on fixture origins. |
| 1.2 | Put digital certificates on sale and take them off | Local | [checkout.go](../go/internal/storefront/checkout.go) | [TestCommerceApprovedExport](../go/server/commerce_operations_test.go) | Verify the selected catalog revision and the withdrawal path. |
| 1.3 | Put printed products on sale and take them off | Local | [checkout.go](../go/internal/storefront/checkout.go) | [TestCommerceSignedStore](../go/server/commerce_test.go) | A private printer product and a public catalog offer require different approvals. |
| 1.4 | Open and close the whole store | Local | [commerce.go](../go/server/commerce.go) | [TestCommerceStop](../go/server/commerce_test.go) | A stop blocks new acceptance. Existing commitments survive. |
| 1.5 | Take orders from the public without an account | Local | [commerce.rs](../rust/src/sale/commerce.rs) | [TestCommerceSignedStore](../go/server/commerce_test.go) | Concurrent retries share an order. The customer opening remains encrypted. |
| 1.6 | Take USDC on Base | Bounded | [shop.go](../go/internal/office/shop.go) | [TestWalletWatcher](../go/internal/office/shop_review_test.go) | USDC testnet evidence only. No mainnet receipt. |
| 1.7 | Take cards in US dollars | Bounded | [cards.go](../go/internal/office/cards.go) | [TestCardCheckoutAndPayment](../go/internal/office/cards_test.go) | Stripe test credentials only. The legacy shop is excluded in the controlled profile. |
| 1.8 | Issue the certificate | Bounded | [shop.go](../go/internal/office/shop.go) | [TestCertificateSlice](../go/internal/office/shop_test.go) | Check the payment and certificate evidence. Issuance uses test fixtures. |
| 1.9 | Sweep paid orders into the treasury | Bounded | [sweep.go](../go/internal/office/sweep.go) | [TestWalletWatcher](../go/internal/office/shop_review_test.go) | Sweep receipts require a separate chain observation. |
| 1.10 | Refund a customer | Bounded | [refund.go](../go/internal/merchant/refund.go) | [TestBoundRefund](../go/internal/merchant/refund_test.go) | The tested refund is bound to the original Stripe charge. |
| 1.11 | Sell evals over an API | Held | [seat.go](../go/internal/merchant/seat.go) | [TestPrivateInvoice](../go/internal/merchant/invoice_test.go) | Private transcript rehearsal only. No customer-facing evaluation service. |
| 1.12 | Invoice a business and collect | Bounded | [invoice.go](../go/internal/merchant/invoice.go) | [TestPrivateInvoice](../go/internal/merchant/invoice_test.go) | Single-line processor test invoice. Combined invoices are refused. |
| 1.13 | Accept money from supporters | Held | [commerce_counter.go](../go/server/commerce_counter.go) | [TestCommerceAgreements](../go/server/commerce_counter_test.go) | Synthetic supporter checkout only. No public contribution acceptance. |
| 1.14 | Let any third party enter a verifiable contract with the company through a website | Held | [counter.rs](../rust/src/sale/commerce/counter.rs) | [TestCommerceAgreements](../go/server/commerce_counter_test.go) | Nonbinding acceptance rehearsal. No open power to enter arbitrary contracts. |
| 2.1 | Make original designs with an image model | Local | [studio.go](../go/internal/merchant/studio.go) | [TestPrivateProduct](../go/internal/merchant/studio_test.go) | The image service used a test response. The output is private until reviewed. |
| 2.2 | Search a print catalog | Local | [catalog.go](../go/internal/merchant/catalog.go) | [TestPrivateProduct](../go/internal/merchant/studio_test.go) | Review the assigned shop and supplier catalog. |
| 2.3 | Upload a design and make a product, with mockup pictures | Local | [catalog.go](../go/internal/merchant/catalog.go) | [TestPrivateProduct](../go/internal/merchant/studio_test.go) | Upload and mockup checks stop short of publication. |
| 2.4 | Quote shipping | Local | [print.go](../go/internal/merchant/print.go) | [TestReviewedOrderAndUncertainResponse](../go/internal/merchant/print_test.go) | Quotes must match the exact variant and destination. |
| 2.5 | Place a print order to the buyer’s address | Local | [print.go](../go/internal/merchant/print.go) | [TestReviewedOrderAndUncertainResponse](../go/internal/merchant/print_test.go) | The approved address is disclosed only in the provider request. |
| 2.6 | Send an order to production and pay for it | Bounded | [print.go](../go/internal/merchant/print.go) | [TestReviewedOrderAndUncertainResponse](../go/internal/merchant/print_test.go) | Production requires separate release and payment evidence. No order was placed. |
| 2.7 | Tell the buyer about shipping and problems | Local | [mail.go](../go/internal/records/mail.go) | [TestMailCases](../go/internal/records/records_test.go) | Shipment and exception notices require order and fulfillment proofs. |

## 6. Communications and sites

Separate private intake, customer contact, company speech and publishing rights. Follow what leaves the Office and how a provider receipt is checked.

**Test the boundary** — Redirect a reply, swap the work repository, change a quoted subscription price and attempt to publish after withdrawal.

[mail.go](../go/internal/records/mail.go) · [work.go](../go/internal/records/work.go) · [project.go](../go/internal/workspace/project.go) · [github.go](../go/server/github.go) · [chat.go](../go/internal/office/chat.go)

`go test -race ./go/internal/records ./go/internal/workspace ./go/internal/ghapp`

| ID | Capability | Evidence | Source | First check | Scope |
|---|---|---|---|---|---|
| 5.1 | Receive mail | Local | [mail.go](../go/internal/records/mail.go) | [TestMailCases](../go/internal/records/records_test.go) | Read one assigned address and seal originals. Domain setup and custody are unverified. |
| 5.2 | Send mail and answer customers | Local | [reply.go](../go/internal/correspondence/reply.go) | [TestMailCases](../go/internal/records/records_test.go) | Individual and template replies recheck the thread. Provider acceptance is distinct from delivery. |
| 5.4 | Receive paper mail and court papers as scans | Bounded | [mail.go](../go/internal/records/mail.go) | [TestMailCases](../go/internal/records/records_test.go) | Intake accepts protected PDF, JPEG and PNG scans. Forwarding arrangements are external. |
| 5.5 | Talk with the public | Local | [chat.go](../go/internal/office/chat.go) | [TestChatNeverApproves](../go/internal/office/chat_test.go) | Public chat offers no approval authority or private tool output. |
| 5.7 | Publish reports about the company | Held | [work.go](../go/internal/records/work.go) | [TestWorkScopeAndReadback](../go/internal/records/records_test.go) | A report still needs a settled public voice and scope. |
| 5.8 | Announce and discuss itself in public | Held | [work.go](../go/internal/records/work.go) | [TestWorkScopeAndReadback](../go/internal/records/records_test.go) | Discussion publication requires speaker authority and disclosure review. |
| 9.1 | Act on the company’s GitHub | Local | [ghapp.go](../go/internal/ghapp/ghapp.go) | [TestMintRefusesWiderToken](../go/internal/ghapp/ghapp_test.go) | A scoped installation cannot increase its permitted repository set. |
| 9.3 | Read and write the company’s task tracker | Local | [work.go](../go/internal/records/work.go) | [TestWorkScopeAndReadback](../go/internal/records/records_test.go) | Issues and project status use a dedicated public work repository. |
| 9.4 | Read and write company documents | Local | [work.go](../go/internal/records/work.go) | [TestWorkScopeAndReadback](../go/internal/records/records_test.go) | Restrict Markdown to the work branch and a single allowed directory. |
| 4.2 | Build, publish, change and remove the company’s websites | Bounded | [project.go](../go/internal/workspace/project.go) | [TestStaticBodyBound](../go/internal/workspace/workspace_test.go) | Static project publishing and withdrawal on scoped infrastructure. |
| 4.3 | Run what the sites need | Bounded | [resources.go](../go/internal/workspace/resources.go) | [TestQueueCloudflareScope](../go/internal/workspace/resources_test.go) | Only the configured service and resource operations are available. |
| 4.5 | Look for, buy and renew domains | Bounded | [registrar.go](../go/internal/workspace/registrar.go) | [TestPrepaidRenewalChecksExpiryPriceAndFunds](../go/internal/workspace/resources_test.go) | Domain access requires separate authority and billing evidence. |
| 4.6 | Take one site down and put it back, or freeze all of them | Local | [project.go](../go/internal/workspace/project.go) | [worker.test.mjs](../ops/sites/worker.test.mjs) | Per-site pause and global freeze use independent controls. |

## 7. Continuity and release

Start from a stopped service. Check which evidence survives recovery and which conditions an outside custodian must establish before running a successor.

**Test the boundary** — Lose a checkpoint, restore as the wrong company, change a deployment input and attempt to settle during a temporary stop.

[operations.go](../go/internal/office/operations.go) · [continuity.go](../go/inspectcmd/continuity.go) · [release.go](../go/internal/records/release.go) · [ship.yml](../.github/workflows/ship.yml) · [Dockerfile](../deploy/Dockerfile)

`go test ./go/inspectcmd ./go/internal/records ./go/internal/routing`

| ID | Capability | Evidence | Source | First check | Scope |
|---|---|---|---|---|---|
| 8.7 | Wind the company down | Bounded | [settlement.go](../go/internal/treasury/settlement.go) | [TestSettlementDispatchAndFinality](../go/internal/treasury/settlement_test.go) | A temporary stop grants no settlement power. Check debts before residual transfers. |
| 9.2 | Release its own new version | Bounded | [release.go](../go/internal/records/release.go) | [TestReleaseOnlyApprovedImageMoves](../go/internal/records/records_test.go) | One approved image change only. Merge, deployed identity and restored state are separate checks. |
| 9.8 | Fetch the government’s sanctions lists daily | Connected | [lists.go](../go/inspectcmd/lists.go) | [TestPairRejectsPartialStaleAndDamagedData](../go/inspectcmd/lists_test.go) | Both public exports were retrieved on December 31. No matching or legal determination. |
| 10.1 | Move to another compute provider | Bounded | [successor.go](../go/inspectcmd/successor.go) | [TestSuccessor](../go/inspectcmd/successor_test.go) | Check the inactive restore and the first signed entry for both successors. Fencing, hardware verification and activation remain external. |
| 10.2 | Run the Director on a machine of its own | Bounded | [routing.go](../go/internal/routing/routing.go) | [TestIsolatedMachineNeedsTwoWitnesses](../go/internal/routing/routing_test.go) | Private TLS fixture with independent readiness and result signatures. Operator provisions and powers the host. |
| 10.3 | Reach the Director’s model by more than one route | Local | [routing.go](../go/internal/routing/routing.go) | [TestNoSecondAnswerOrDirectFallback](../go/internal/routing/routing_test.go) | A direct availability refusal may try the relay. Ambiguous outcomes stop. |
| 10.5 | Change vendors for mail, domain, DNS, code hosting, model routing and record stamping | Bounded | [switch_client.go](../go/internal/workspace/switch_client.go) | [TestClientModelPreservesSignedIdentity](../go/internal/workspace/switch_test.go) | Independent checks for each provider transfer. No live change of registrar, mail or routing. |
