# Wallet checkout review

[Wallet store #46](https://github.com/Coeternal-LLC/director-office/pull/46) proposed test USDC for printed products. This scoped follow-up to [#51](https://github.com/Coeternal-LLC/director-office/pull/51) preserves the checkout scenarios offline. **Print admission remains USD only.** No wallet sale, payment or supplier order can be made through this change.

## Run locally

From the repository root with the Go modules cached, run

```sh
GOPROXY=off go test -race -count=3 -timeout 60s -run '^TestWallet' ./go/internal/storefront
GOPROXY=off go test -race -count=3 -timeout 60s -cover ./go/internal/storefront
GOPROXY=off go vet ./go/internal/storefront
```

The three new files end in `_test.go`. No Rust build, listener, secret, RPC, provider or chain is needed. The [current checkout](../../go/internal/storefront/checkout.go) reads the fixture's approved USD offer. It keeps the sole retail price, variant and supply. Its HTTP handler rejects price, quantity, currency and variant overrides. A simulated USD intake produces one fixture receipt and no invoice. The original request can retrieve that receipt after closure.

The [Rust sale book](../../rust/src/sale.rs) still limits printed orders to USD. Its [refund replay](../../rust/src/sale/refund.rs) also requires an authenticated USD charge. These Go checks do not exercise Rust or verify signatures. The [customer handlers](../../go/internal/storefront/README.md) remain unmounted.

## Crosswalk to #46

[The log repair](https://github.com/Coeternal-LLC/director-office/pull/53) is a separate change against the existing Go service. It keeps card, print and GitHub inputs verifiable without adding a payment method.

The historical links pin `codex/rebased-wallet-store` at `03891df3396d4451eb3ca0b1b598f50abef84827`. The right column identifies which observations come from current application code and which are test models.

| Historical test | Local exercise | Evidence |
| --- | --- | --- |
| [TestQuoteAndOrder](https://github.com/Coeternal-LLC/director-office/blob/03891df3396d4451eb3ca0b1b598f50abef84827/go/internal/printorder/printorder_test.go#L76) and [TestPrintOrderRefusedBeforePayment](https://github.com/Coeternal-LLC/director-office/blob/03891df3396d4451eb3ca0b1b598f50abef84827/go/internal/office/walletprint_test.go#L323) | [TestWalletQuoteAndAdmissionBoundary and TestWalletQuoteLimits](../../go/internal/storefront/wallet_quote_test.go) | Current offer selection, buyer validation, HTTP refusal and `approval.ShopLimit` reader. Synthetic product, enabled variant, one unit, standard shipping and historical cost cap. Item 1,200 plus shipping 500 plus a 10% allowance gives 1,870 cents. The 1,250-cent fixture retail price stays unchanged. |
| [TestStoreClosesAndReopens](https://github.com/Coeternal-LLC/director-office/blob/03891df3396d4451eb3ca0b1b598f50abef84827/go/internal/office/walletprint_test.go#L378) and [TestSlowPrinterHoldsNobodyUpAndQuotesAreLimited](https://github.com/Coeternal-LLC/director-office/blob/03891df3396d4451eb3ca0b1b598f50abef84827/go/internal/office/walletprint_test.go#L515) | [TestWalletQuoteRechecksCatalog](../../go/internal/storefront/wallet_quote_test.go) and [newWalletCase](../../go/internal/storefront/wallet_watch_test.go) | Current checkout reads an existing order before looking up the latest listing. The model samples the offer and cap on both sides of a simulated quote and refuses changes. Director decisions, locks and rate limits remain untested here. |
| [TestPartPaymentNeedsAPersonWhenTheOrderExpires and TestPaymentTheScanMissedIsNotExpired](https://github.com/Coeternal-LLC/director-office/blob/03891df3396d4451eb3ca0b1b598f50abef84827/go/internal/office/walletprint_test.go#L479-L514), [TestDustDoesNotKeepAnOrderOpen and TestUncountedPartPaymentIsOwedWhenTheWaitEnds](https://github.com/Coeternal-LLC/director-office/blob/03891df3396d4451eb3ca0b1b598f50abef84827/go/internal/office/walletprint_test.go#L759-L820) | [TestWalletLatePayments and TestWalletWatcherMatchesOrder](../../go/internal/storefront/wallet_watch_test.go) | Current [shop grace period](../../go/internal/shop/payment_rule.go) and unit conversion. Model only for cumulative confirmations, lagging logs, full payment before recorded expiry, final expiry, and the extra ten-minute wait for uncounted partial payments. A balance alone cannot prove payment. |
| [TestPrintedOrderFromPaymentToHold](https://github.com/Coeternal-LLC/director-office/blob/03891df3396d4451eb3ca0b1b598f50abef84827/go/internal/office/walletprint_test.go#L269) and [TestPrintThatLooksWrongIsFlaggedNotRefused](https://github.com/Coeternal-LLC/director-office/blob/03891df3396d4451eb3ca0b1b598f50abef84827/go/internal/office/walletprint_test.go#L461) | [TestWalletPaymentToHold](../../go/internal/storefront/wallet_recovery_test.go) | Model only. Require a full confirmed amount, matching line, order ID, observed hold and actual cost within the original limit. Flag a missing cost or unexpected status for review. |
| [TestPrintInterruptedByAStop](https://github.com/Coeternal-LLC/director-office/blob/03891df3396d4451eb3ca0b1b598f50abef84827/go/internal/office/walletprint_test.go#L446) and [TestResolve](https://github.com/Coeternal-LLC/director-office/blob/03891df3396d4451eb3ca0b1b598f50abef84827/go/internal/toolsets/storefront/storefront_test.go#L181) | [TestWalletInterruptedHoldReplay](../../go/internal/storefront/wallet_recovery_test.go) | Current Go JSONL store reopens a temporary unsigned fixture. A missing result requires review. A modeled retry requires an explicit absence observation and a late answer cannot complete a different attempt. |
| [TestSettledPaidOrderIsNotPrinted and TestOverpaymentIsOwedBack](https://github.com/Coeternal-LLC/director-office/blob/03891df3396d4451eb3ca0b1b598f50abef84827/go/internal/office/walletprint_test.go#L678-L757) | [TestWalletResolutionAndOverpayment](../../go/internal/storefront/wallet_recovery_test.go) | Model only. A settled order cannot start printing. A concurrent successful hold requires review. A cent or more in excess remains visible separately from fulfillment. Resolution labels move no money. |

## Pending review

The simulated limit name has no production registration. The test wallet amount uses the historical comparison convention for a fixed fixture only. It supplies no exchange rate, invoice, payment proof or pricing authority. The replay fixtures represent selected outcomes without importing #46's second shop or its journal format.

Before any operational integration, review seller authority and price currency, core-owned custody, idempotent payment and refund evidence, and private delivery records. The historical browser wallet, x402 signatures, gas sponsorship, rebroadcast, sweep, live watcher, printer calls, publication, manager operations, audit alerts and staging configuration remain outside this change.
