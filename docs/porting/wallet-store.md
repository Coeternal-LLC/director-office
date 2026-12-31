# Wallet storefront review

The [commerce review](../commerce.md) supersedes the three synthetic wallet simulations in #54. The original comparison point for #46 is [03891df](https://github.com/Coeternal-LLC/director-office/tree/03891df3396d4451eb3ca0b1b598f50abef84827/go/internal/office). Its print-wallet design has no second checkout in this tree.

| Earlier case | Current executable evidence |
| --- | --- |
| Quote and admission, changed product, close and reopen | `TestCommerceSignedStore`, `TestClosedVariant` and `TestReviewedOrderAndUncertainResponse` check signed catalog revisions, supply, matching item, standard shipping, observed tax and capped release. |
| The payment scan missed a payment, dust, partial and excess deposits | `TestWalletWatcher` and `TestWalletTransferEvidence` run the actual testnet certificate watcher with an isolated JSON-RPC peer. |
| Interrupted print, resolution and overpayment | `TestReviewedOrderAndUncertainResponse` checks the actual printer client, unique readback, lost submission and changed details. `TestWalletWatcher` retains excess outside the treasury and recovers a lost sweep response by transaction hash. |

The print settlement signoff and the testnet wallet are separate paths. No wallet-funded print, automatic refund, live card sale or transfer of excess is implied. Missing evidence keeps a submission unresolved.
