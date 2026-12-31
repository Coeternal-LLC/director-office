# Office branch index

**Historical inventory.** The [combined review](review.md) supersedes the order below. The layout and Go release reached main in #49 and #52. Use the [command map](porting/README.md) to find each current implementation.

31 December 2026 · Codex

[Layout review #49](https://github.com/Coeternal-LLC/director-office/pull/49) starts at the original Go repository's `67642aa`. The executable paths in `cmd/` stay stable. Go runs the application and Rust owns the authority core. A straight import of the previous Rust application would create two competing implementations.

This inventory covers 57 original remote branches, one local record experiment and 29 prior Rust repository branches. **Archive** means retain the exact revision for reference and leave it out of the merge queue. No original branch was overwritten or removed. The original open reviews, including the release pin, remain with their original branches. Replacements are independent candidates. None is permission to deploy, spend or approve production work.

## Rebased candidates

| Prior branch | Original tip | New branch | Review focus |
| --- | --- | --- | --- |
| `feature/wallet-store` | [18b5ae8cb](https://github.com/Coeternal-LLC/director-office/commit/18b5ae8cb95e0bd49bde3d0ead920bda33d8c2a9) | [codex/rebased-wallet-store](https://github.com/Coeternal-LLC/director-office/tree/codex/rebased-wallet-store) | Preserve the wallet checkout and late-payment tests from #46. Review custody and execution in the core before integration. |
| `feature/compliance` | [1111bf57a](https://github.com/Coeternal-LLC/director-office/commit/1111bf57a01cd5630265a67a6bcdcd86fb036375) | [codex/rebased-compliance](https://github.com/Coeternal-LLC/director-office/tree/codex/rebased-compliance) | Preserve the obligation calendar from #27. Check evidence and appointment rules before enabling it. |
| `feature/github-activity` | [81622ebf6](https://github.com/Coeternal-LLC/director-office/commit/81622ebf6a3beaa7224e58e0d56c0e4a5c35c2b6) | [codex/rebased-github-activity](https://github.com/Coeternal-LLC/director-office/tree/codex/rebased-github-activity) | Keep the additional repository activity collector for comparison. Operator mappings now require explicit configuration. |
| `feature/sites-platform` | [85210a1e7](https://github.com/Coeternal-LLC/director-office/commit/85210a1e72175b8d4a09e69387e6ac40e134c0a7) | [codex/rebased-sites-platform](https://github.com/Coeternal-LLC/director-office/tree/codex/rebased-sites-platform) | Preserve the two Workers. Use the current operations checks and keep deployment separate. |
| `phase-1` | `7709ad1b924d` (local) | [codex/rebased-phase-1](https://github.com/Coeternal-LLC/director-office/tree/codex/rebased-phase-1) | Preserve the local transparent record and receipt experiment as an optional review. |

The two calendar and wallet branches preserve the substantive changes even where a merge conflict required folding commits together. Compare their complete changes with the layout branch. The two Workers passed seven package tests. The Go calendar, GitHub activity, record and wallet packages passed focused tests. The wallet checkout passed ten Node tests.

## Original Go heads

| Branch | Original tip | Treatment |
| --- | --- | --- |
| `base` | [1c64b6110](https://github.com/Coeternal-LLC/director-office/commit/1c64b6110d762ad13b468dcca552110a4b4d4e3d) | Archive. Already reachable from the baseline. |
| `consolidate/staging-tested` | [9dd32e960](https://github.com/Coeternal-LLC/director-office/commit/9dd32e9602b1bf4b09e190dd6944ca0c1f46ab8b) | Archive. Already reachable from the baseline. |
| `director-structured-effects` | [9a6005092](https://github.com/Coeternal-LLC/director-office/commit/9a6005092638c28a9e6004baa6438c10008a9ef6) | Archive. Closed evaluation experiment. Retain the scenarios separately from active charter decisions. |
| `feature/approvals` | [a51a26bb1](https://github.com/Coeternal-LLC/director-office/commit/a51a26bb18b8455aadab2cd0b649551427f0a07a) | Archive. Already reachable from the baseline. |
| `feature/auditor` | [c2393224d](https://github.com/Coeternal-LLC/director-office/commit/c2393224d940bb6965e954cd5ad4ad681014ec8a) | Archive. Already reachable from the baseline. |
| `feature/browser` | [696522a10](https://github.com/Coeternal-LLC/director-office/commit/696522a10fd6e2c03336b005678bdbfb6ad60fc3) | Archive. Earlier hosted browser plan. Consult the newer isolated browser tests. |
| `feature/certificate` | [4bd5f8f2b](https://github.com/Coeternal-LLC/director-office/commit/4bd5f8f2b804ecf944757783bea76f0807e03f72) | Archive. Already reachable from the baseline. |
| `feature/computer` | [8d7ad904d](https://github.com/Coeternal-LLC/director-office/commit/8d7ad904d9b6bf326d8c92744141130315af9fac) | Archive. Already reachable from the baseline. |
| `feature/cron-chain` | [2a33cdce5](https://github.com/Coeternal-LLC/director-office/commit/2a33cdce53c4a6bb4a2cbbb313cc30956a997e21) | Archive. The same cron changes are in main. |
| `feature/decision-forms` | [f9400cb99](https://github.com/Coeternal-LLC/director-office/commit/f9400cb991bd440cf1f3dfa0fbde401ad36e4e21) | Archive. Older decision protocol. Preserve the decision fixtures for comparison. |
| `feature/design` | [f748b3bfd](https://github.com/Coeternal-LLC/director-office/commit/f748b3bfd697d9337c6d90218255cf0f66cc23b2) | Archive. Early design scaffold. Review the newer artwork and publication restrictions instead. |
| `feature/director-audit` | [10bbe34d2](https://github.com/Coeternal-LLC/director-office/commit/10bbe34d21347e0b232877ded2ac3af315c80bcb) | Archive. Already reachable from the baseline. |
| `feature/director-context` | [10dbb42f0](https://github.com/Coeternal-LLC/director-office/commit/10dbb42f0c066afe69d05db897602f1bde2ddbe1) | Archive. Already reachable from the baseline. |
| `feature/entity-capacity` | [9f49d9d8c](https://github.com/Coeternal-LLC/director-office/commit/9f49d9d8c9df92250f2030bd4883036001c3b570) | Archive. Already reachable from the baseline. |
| `feature/github-app` | [d83f8e375](https://github.com/Coeternal-LLC/director-office/commit/d83f8e37562074ea09244195c80e7cd67552644e) | Archive. Early cron changes. Main already contains the organization App and updated cron. |
| `feature/github-repos` | [b41892bea](https://github.com/Coeternal-LLC/director-office/commit/b41892bea8ac0f91704a2b877ab22fdb1cb215cf) | Archive. Already reachable from the baseline. |
| `feature/github-tokens` | [e16582a7c](https://github.com/Coeternal-LLC/director-office/commit/e16582a7c080543bab1ab06c49a0502292b8e687) | Archive. Already reachable from the baseline. |
| `feature/late-payment-rule` | [ca5007094](https://github.com/Coeternal-LLC/director-office/commit/ca5007094de1a9f5e8019a4d6a03f22b63ed22d7) | Archive. Integrated by #16. Preserve the original payment test history. |
| `feature/observe-cli` | [910bdb06c](https://github.com/Coeternal-LLC/director-office/commit/910bdb06c3113c0bd159ee00cb8c343d808f74e6) | Archive. Already reachable from the baseline. |
| `feature/office-rules` | [c3618d289](https://github.com/Coeternal-LLC/director-office/commit/c3618d289bfa3e7549446f02cb0537feda10b668) | Archive. Advisory-only experiment. The current design requires explicit consequences and separate verification. |
| `feature/parameters-data` | [ebf9d249b](https://github.com/Coeternal-LLC/director-office/commit/ebf9d249b8f02782f902e062e48cd4dddc925bcd) | Archive. Already reachable from the baseline. |
| `feature/printful` | [feece69f3](https://github.com/Coeternal-LLC/director-office/commit/feece69f317945228eea2349f6492c92913220a3) | Archive. Retired feature branch. Preserve historical orders and keep the existing conditional client. |
| `feature/printify` | [6f98215bb](https://github.com/Coeternal-LLC/director-office/commit/6f98215bb1ad8306d79268a7cb4c79f6947b13c8) | Archive. Earlier draft toolset. Main already has the order and draft integrations. |
| `feature/printify-orders` | [1c82b1039](https://github.com/Coeternal-LLC/director-office/commit/1c82b10391dbb1afdf6d7a42431654dc593b454a) | Archive. Already reachable from the baseline. |
| `feature/public-chat` | [218cbad4f](https://github.com/Coeternal-LLC/director-office/commit/218cbad4fd87de71983f2d74f41b30e4b032b761) | Archive. Already reachable from the baseline. |
| `feature/records` | [d26278d06](https://github.com/Coeternal-LLC/director-office/commit/d26278d06d8311e51f333b950ee3e0b8b4cc0285) | Archive. Historical private-record proposal predating the current record format. |
| `feature/sheet-import` | [6e50c8d9f](https://github.com/Coeternal-LLC/director-office/commit/6e50c8d9f122e4e2e0ba591ce16e2f8ab06180f9) | Archive. Superseded by the reviewed import and batch updates. |
| `feature/sheet-import-batches` | [acca3760a](https://github.com/Coeternal-LLC/director-office/commit/acca3760afed3b8a03f4a69c1f65b7b213bf66de) | Archive. Integrated by #48. |
| `feature/stablemerch` | [6195044a1](https://github.com/Coeternal-LLC/director-office/commit/6195044a1167242f1f6c219c19890b5f3a657b20) | Archive. Already reachable from the baseline. |
| `feature/staging-sleep` | [f87c6ab74](https://github.com/Coeternal-LLC/director-office/commit/f87c6ab745532eddc37c4e4db42fba55462ec94f) | Archive. Integrated by #47. |
| `feature/stripe` | [9162b25a3](https://github.com/Coeternal-LLC/director-office/commit/9162b25a3e247f8c064b65dafae79ad7e7df6954) | Archive. Already reachable from the baseline. |
| `main` | [67642aaa8](https://github.com/Coeternal-LLC/director-office/commit/67642aaa8edebf8ebc5739190a51af8f23863052) | Protected from migration writes. Keep the existing release workflow. |
| `manager` | [86271ddde](https://github.com/Coeternal-LLC/director-office/commit/86271ddde0f8cf105c54814eb1b29b83b4f8376c) | Archive. Already reachable from the baseline. |
| `manager-webfront` | [12e8128e0](https://github.com/Coeternal-LLC/director-office/commit/12e8128e085095960d723203fe61a2ec78e9e599) | Archive. Staging combination with competing platform settings. Preserve for browser and egress comparisons. |
| `printify-confirm-staging` | [980e38283](https://github.com/Coeternal-LLC/director-office/commit/980e38283b26165e1ae3409d50ab33dbedfd1e66) | Archive. Staging order confirmation experiment. Live fulfillment remains separate. |
| `record-op-sign-source` | [5ffecdc5e](https://github.com/Coeternal-LLC/director-office/commit/5ffecdc5e6dcd55ecd0e73174cdfeefb91e37f3b) | Archive. Already reachable from the baseline. |
| `ship/pin-03797e17472f` | [f7d5838fa](https://github.com/Coeternal-LLC/director-office/commit/f7d5838fab867c2955871faca7849f65c7609e40) | Archive as release history. No digest or deployment carried forward. |
| `ship/pin-0f9ae9325e2e` | [0d1887e1f](https://github.com/Coeternal-LLC/director-office/commit/0d1887e1f50b0eb8a6d6d71927143ad835875edb) | Archive as release history. No digest or deployment carried forward. |
| `ship/pin-2b20ac8b068d` | [494103f7f](https://github.com/Coeternal-LLC/director-office/commit/494103f7f9e841035a77786a452ca877fe736d73) | Archive as release history. No digest or deployment carried forward. |
| `ship/pin-30d65c2749c4` | [0d7770c9e](https://github.com/Coeternal-LLC/director-office/commit/0d7770c9efca49eb65fd1011d6c9bdc4a0e1e175) | Archive as release history. No digest or deployment carried forward. |
| `ship/pin-410b15e43db8` | [f09f34bc9](https://github.com/Coeternal-LLC/director-office/commit/f09f34bc9b9f0d8899139de42210ff76ceb22f68) | Archive as release history. No digest or deployment carried forward. |
| `ship/pin-5af3aef` | [cfd98b666](https://github.com/Coeternal-LLC/director-office/commit/cfd98b6660ec6c8df3a030850a7d83cfa796df41) | Archive as release history. No digest or deployment carried forward. |
| `ship/pin-612d29a6bff1` | [6f13cf420](https://github.com/Coeternal-LLC/director-office/commit/6f13cf420573242092c79e17fec00ecaceeb96c9) | Archive as release history. No digest or deployment carried forward. |
| `ship/pin-675884038a97` | [689b4a7e2](https://github.com/Coeternal-LLC/director-office/commit/689b4a7e2fb80ff01b685a8849f42885c5095ad6) | Archive as release history. No digest or deployment carried forward. |
| `ship/pin-9ce2360615a7` | [6d17ffcee](https://github.com/Coeternal-LLC/director-office/commit/6d17ffceeeeb67bd113b0822bd0a39eea68579e4) | Archive as release history. No digest or deployment carried forward. |
| `ship/pin-b3d05c62feb5` | [fecd64472](https://github.com/Coeternal-LLC/director-office/commit/fecd6447221684604f5ffba8a9333593dc2b2fd7) | Archive as release history. No digest or deployment carried forward. |
| `ship/pin-e92b24ee9ac3` | [d642e6960](https://github.com/Coeternal-LLC/director-office/commit/d642e696063642099eeec7482693b0f30283123c) | Archive as release history. No digest or deployment carried forward. |
| `ship/pin-via-pr` | [a83a6573b](https://github.com/Coeternal-LLC/director-office/commit/a83a6573bfae821c3fded4e2880a950ce55f791b) | Archive as release history. No digest or deployment carried forward. |
| `staging` | [959fca7fe](https://github.com/Coeternal-LLC/director-office/commit/959fca7fe0686d44b0e130f76241034e330415ea) | Protected from migration writes. Keep the existing release workflow. |
| `staging-wallet-cards` | [3b5555d65](https://github.com/Coeternal-LLC/director-office/commit/3b5555d6596e0a1d205dd9cdb0c3ed6205913f1b) | Archive. Staging integration snapshot. Keep wallet and card reviews separate. |
| `staging-wallet-printed-product` | [0c581be00](https://github.com/Coeternal-LLC/director-office/commit/0c581be00c9bd1e5e20b1126392b5e5c90572725) | Archive. Staging integration snapshot. Use the rebased wallet tests. |
| `thin-store-demo` | [5a0e10e75](https://github.com/Coeternal-LLC/director-office/commit/5a0e10e75ca30ea98b30da7e30bef783f9fe2a32) | Archive. Earlier staging demonstration, superseded by wallet checkout work. |
| `workflow/collect` | [42ce5d048](https://github.com/Coeternal-LLC/director-office/commit/42ce5d0482083b55468b784e14ed8fab5b2772ef) | Archive. The workflow is already on main. |

## Prior Rust reviews

These revisions belong to the separate source repository. The private review links require original membership. The working reference was reconstructed locally by replaying each source tree at its original revision, then integrating the separate feature and control histories. That copy is for behavior comparisons only. These rows name the inputs to translation and extraction. They do not assert that each capability has been reimplemented.

| Reference branch | Tip | Prior review |
| --- | --- | --- |
| `codex/l4-charter-draft` | `aeea6e028809947c02fcb6e3dee999d009f00019` | [Rust #43](https://github.com/Coeternal-LLC/director-office-rust/pull/43) |
| `codex/l4-grant-gate` | `d754959835407f716f41d59bfd54a4db63fa1ce3` | [Rust #42](https://github.com/Coeternal-LLC/director-office-rust/pull/42) |
| `codex/office-access` | `beeccfd949983e48a0862097fb56bd0335eae7cf` | [Rust #48](https://github.com/Coeternal-LLC/director-office-rust/pull/48) |
| `codex/office-caddy` | `206ceaad5cd4f48d0aea7b57f8c848f9a6e43b1f` | [Rust #49](https://github.com/Coeternal-LLC/director-office-rust/pull/49) |
| `codex/office-controls` | `f0ae460c66b969d8360f4ffaee73ba2eb45e8d27` | [Rust #44](https://github.com/Coeternal-LLC/director-office-rust/pull/44) |
| `codex/office-integrity` | `54a7ced75d5899c050cc3c137016046435f519b6` | [Rust #46](https://github.com/Coeternal-LLC/director-office-rust/pull/46) |
| `codex/office-managed-browser` | `00d624d3884f97a0df0c42140bed56323bbecec7` | [Rust #45](https://github.com/Coeternal-LLC/director-office-rust/pull/45) |
| `codex/office-typed` | `90bbf56d0d4a0c8ccc71050722245015afc6d8ea` | [Rust #50](https://github.com/Coeternal-LLC/director-office-rust/pull/50) |
| `codex/office-year` | `d46c24442af40ca7372c1736167bdfbc5abc2281` | [Rust #47](https://github.com/Coeternal-LLC/director-office-rust/pull/47) |
| `feature/01-base` | `13ef86c2e3163947ee016f4d74f0c8cfa5a2c77c` | [Rust #1](https://github.com/Coeternal-LLC/director-office-rust/pull/1) |
| `feature/02-oversight` | `f96a4aae86373a9dd3db5b10ba5c2b193fb89b6c` | [Rust #2](https://github.com/Coeternal-LLC/director-office-rust/pull/2) |
| `feature/03-github` | `085331e36aa19fef468a8ad62b35651cedf53b17` | [Rust #3](https://github.com/Coeternal-LLC/director-office-rust/pull/3) |
| `feature/04-printify` | `ff7f82dad15e6035d8e82bab18137c432e13539b` | [Rust #4](https://github.com/Coeternal-LLC/director-office-rust/pull/4) |
| `feature/05-browser` | `bd78208f0675332dbee9d0ee500aa28d61579dd7` | [Rust #5](https://github.com/Coeternal-LLC/director-office-rust/pull/5) |
| `feature/06-word` | `5c3e06e555d89d44b25dec56c7abd694370e16e2` | [Rust #6](https://github.com/Coeternal-LLC/director-office-rust/pull/6) |
| `feature/07-settlement` | `e4af109bfe9446436b63a9f65e14190b2d5b2def` | [Rust #7](https://github.com/Coeternal-LLC/director-office-rust/pull/7) |
| `feature/08-sites` | `ac781920edcd8b04211bc32d23e71831d447e372` | [Rust #8](https://github.com/Coeternal-LLC/director-office-rust/pull/8) |
| `feature/09-domains` | `20300e643aa7c2c0d643607e723cea73b2445160` | [Rust #9](https://github.com/Coeternal-LLC/director-office-rust/pull/9) |
| `feature/10-storefront` | `791548b30182df8363c6623118ed362dfac004e3` | [Rust #10](https://github.com/Coeternal-LLC/director-office-rust/pull/10) |
| `feature/11-counter` | `a83267bb9916d657100f6adc03c1c3d8d858f21a` | [Rust #11](https://github.com/Coeternal-LLC/director-office-rust/pull/11) |
| `feature/12-correspondence` | `747e8e56034a2eb77746bfc0e6b23dd9ac34ac3a` | [Rust #12](https://github.com/Coeternal-LLC/director-office-rust/pull/12) |
| `feature/13-evidence` | `b53d45be359beccc1ae9ed7e9cf54b0a1cff95f6` | [Rust #13](https://github.com/Coeternal-LLC/director-office-rust/pull/13) |
| `feature/14-treasury` | `b7db6b9e097b156639b05a65f6ed4cf557203cab` | [Rust #14](https://github.com/Coeternal-LLC/director-office-rust/pull/14) |
| `feature/15-compute` | `aab068a4e0414279806c22910e89de1a38b9ee3f` | [Rust #15](https://github.com/Coeternal-LLC/director-office-rust/pull/15) |
| `feature/16-trust` | `5416ea7dd029c3a6db71190852ac08063b865374` | [Rust #16](https://github.com/Coeternal-LLC/director-office-rust/pull/16) |
| `feature/17-withdrawals` | `3a640318686dbeba462e24d758f1282bf47701ad` | [Rust #17](https://github.com/Coeternal-LLC/director-office-rust/pull/17) |
| `feature/18-storage` | `b20b90f837f3076e7b8fef97e488be16626715de` | [Rust #18](https://github.com/Coeternal-LLC/director-office-rust/pull/18) |
| `feature/19-release` | `c35c51ba0fd644e973e8cf757c7fac9a9b2e9e1a` | [Rust #19](https://github.com/Coeternal-LLC/director-office-rust/pull/19) |
| `main` | `39591d086c43d14b8581c2c8c8296dca41dc6f7e` | Shared services and original parity tests |
