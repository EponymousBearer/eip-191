# Assignment 11: EIP-191 Signed Data Standard

**Course:** Saylani Mass IT Training. Blockchain & Smart Contract Development
**Topic:** EIP-191 signatures (`personal_sign`), `ecrecover`, replay protection
**Tooling:** Solidity 0.8.24 · Foundry · cast

A user can sign data **off-chain** with their private key (free, no gas). A smart contract can later
check that signature **on-chain** and learn *who* signed it. EIP-191 defines the format of the bytes that
get signed so that a signed message can never be mistaken for a signed Ethereum transaction:

```
0x19 ‖ <1-byte version> ‖ <version-specific data> ‖ <data to sign>
```

| Version | Name | What is signed |
|---|---|---|
| `0x45` ("E") | `personal_sign` | `"\x19Ethereum Signed Message:\n" + len(message) + message` |
| `0x00` | Data with intended validator | `0x19 ‖ 0x00 ‖ validatorAddress ‖ data` |
| `0x01` | Structured data | EIP-712 (see Assignment 12) |

`EIP191Verifier` implements the version `0x45` flow by hand, step by step (hash → prefix → split → `ecrecover`),
and uses it for a practical **signature-based claim**: a trusted backend signs a voucher
`(to, amount, nonce)`, and the user submits it to `claim()` to receive points. Each voucher can be used only once.

- 📘 Theory notes and a line-by-line code walkthrough (Roman Urdu): [NOTES.md](NOTES.md)


<!-- sepolia-deployment:start -->

## Sepolia Testnet Deployment (verified on Etherscan)

Deployed with Foundry (`forge script ... --broadcast --verify`) by `0xE4A1B4F4b145eaaE81AAf90211e35A60c1A1d7D4`. Chain ID 11155111.

| Script | Contract | Address (verified source) | Tx |
|---|---|---|---|
| `DeployEIP191Verifier.s.sol` | EIP191Verifier | [`0x1da8b8f28d8571e36806032637828e29e5858839`](https://sepolia.etherscan.io/address/0x1da8b8f28d8571e36806032637828e29e5858839#code) | [`0x42052e5f…`](https://sepolia.etherscan.io/tx/0x42052e5f0408960d092b12c07c37a598aa04bf3662c7e871f1f3ee8a68b65853) |

<!-- sepolia-deployment:end -->

---

## 1. Project structure

```
11-eip-191/
├── src/EIP191Verifier.sol                 Hashing, signature split, ecrecover, verify, claim, version 0x00 helper
├── test/EIP191Verifier.t.sol              23 tests (vm.sign, wrong signer, tampering, replay, malleability, fuzz)
├── script/DeployEIP191Verifier.s.sol      Deployment script (trusted signer from SIGNER env var)
└── NOTES.md                               Theory and walkthrough
```

## 2. How to run

```bash
git clone --recursive <this-repo>
cd 11-eip-191
forge build
forge test -vv

# deploy (SIGNER = backend address whose vouchers are accepted; defaults to the deployer)
SIGNER=<backend-address> forge script script/DeployEIP191Verifier.s.sol --rpc-url <RPC_URL> --broadcast --private-key <PRIVATE_KEY>
```

## 3. Signing off-chain with `cast` (same as MetaMask `personal_sign`)

The private key below is Anvil's public test account #0. Never use it on a real network.

```bash
# 1. messageHash = keccak256(abi.encodePacked(to, amount, nonce))
$ cast keccak $(cast abi-encode --packed "f(address,uint256,uint256)" 0x70997970C51812dc3A010C7d01b50e0d17dc79C8 100 1)
0xa2339c0a8a08ddb4b90e343ee1a54127b724329550219cc4c5b8ea02c4a63420

# 2. sign it (cast adds "\x19Ethereum Signed Message:\n32" automatically)
$ cast wallet sign --private-key 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 0xa2339c0a8a08ddb4b90e343ee1a54127b724329550219cc4c5b8ea02c4a63420
0x4120f7153da92991ff30eccaf97a4d0cbef0480802f2c01006b86975a967655e3693b84a4c0c96b43e2a877b483268acc73eefb6179b2838673bfe370198a8bd1c

# 3. verify off-chain
$ cast wallet verify --address 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 0xa2339c0a...63420 0x4120f7...a8bd1c
Validation succeeded. Address 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 signed this message.
```

The test `test_OffChainCastSignatureVerifies` uses exactly this signature and checks that the contract
recovers the same signer, which shows the on-chain hashing matches what wallets do.

## 4. Contract functions

| Function | Type | Description |
|---|---|---|
| `getMessageHash(to, amount, nonce)` | pure | `keccak256(abi.encodePacked(to, amount, nonce))` |
| `getEthSignedMessageHash(messageHash)` | pure | `keccak256("\x19Ethereum Signed Message:\n32" ‖ messageHash)` |
| `splitSignature(sig)` | pure | Splits a 65-byte signature into `r` (32), `s` (32), `v` (1) using assembly |
| `recoverSigner(ethSignedHash, sig)` | pure | Checks `s` (low-s) and `v` (27/28), then `ecrecover` |
| `verify(expectedSigner, to, amount, nonce, sig)` | pure | `true` if `expectedSigner` signed `(to, amount, nonce)` |
| `claim(amount, nonce, sig)` | write | Uses `msg.sender` as `to`; checks replay + backend signature, credits `balances` |
| `getIntendedValidatorHash(dataHash)` | view | EIP-191 version `0x00`: `keccak256(0x19 ‖ 0x00 ‖ address(this) ‖ dataHash)` |
| `signer()`, `balances(addr)`, `usedHashes(hash)` | view | Public state |

**Errors:** `InvalidSignatureLength`, `InvalidSignatureS`, `InvalidSignatureV`, `InvalidSigner`, `AlreadyClaimed`, `ZeroAddress`.

## 5. Concepts → where in code

| Concept | Where |
|---|---|
| Hash the data first | `getMessageHash` (`abi.encodePacked` + `keccak256`) |
| EIP-191 prefix `\x19Ethereum Signed Message:\n32` | `getEthSignedMessageHash` |
| Signature layout `r ‖ s ‖ v` (65 bytes) | `splitSignature` (inline assembly `mload` / `byte`) |
| `ecrecover` returns `address(0)` on failure | `recoverSigner` |
| Signature malleability (low-s rule) | `HALF_CURVE_ORDER` check in `recoverSigner`; `test_RevertWhen_MalleableHighS` |
| Replay protection (nonce + used-hash mapping) | `usedHashes` in `claim`; `test_RevertWhen_ClaimReplay` |
| Binding the voucher to the caller | `claim` hashes `msg.sender`; `test_RevertWhen_ClaimStolenVoucher` |
| Version `0x00` (intended validator) | `getIntendedValidatorHash`; `test_IntendedValidatorHashBindsContract` |
| `vm.sign` / `makeAddrAndKey` | Test helper `_sign` |
| Fuzz testing | `testFuzz_SignAndVerify` (random private key, address, amount, nonce) |

## 6. Test results

```
Ran 23 tests for test/EIP191Verifier.t.sol:EIP191VerifierTest
[PASS] testFuzz_SignAndVerify(uint256,address,uint256,uint256) (runs: 256, μ: 48209, ~: 48157)
[PASS] test_Claim() (gas: 128249)
[PASS] test_ClaimNewNonceWorks() (gas: 192869)
[PASS] test_DeployScript() (gas: 2335229)
[PASS] test_EthSignedMessageHashHasPrefix() (gas: 7618)
[PASS] test_GetMessageHash() (gas: 12930)
[PASS] test_IntendedValidatorHashBindsContract() (gas: 1005587)
[PASS] test_OffChainCastSignatureVerifies() (gas: 21925)
[PASS] test_RecoverSigner() (gas: 48390)
[PASS] test_RevertWhen_ClaimReplay() (gas: 134450)
[PASS] test_RevertWhen_ClaimStolenVoucher() (gas: 61298)
[PASS] test_RevertWhen_ClaimTamperedAmount() (gas: 61299)
[PASS] test_RevertWhen_ClaimWrongSigner() (gas: 61321)
[PASS] test_RevertWhen_InvalidV() (gas: 20981)
[PASS] test_RevertWhen_MalleableHighS() (gas: 28882)
[PASS] test_RevertWhen_SignatureLengthWrong() (gas: 10062)
[PASS] test_RevertWhen_SignerZero() (gas: 227332)
[PASS] test_SignWithoutPrefixFails() (gas: 34506)
[PASS] test_SignerIsSet() (gas: 8037)
[PASS] test_SplitSignature() (gas: 20869)
[PASS] test_VerifyTamperedMessageFails() (gas: 57040)
[PASS] test_VerifyValidSignature() (gas: 38819)
[PASS] test_VerifyWrongSignerFails() (gas: 38777)
Suite result: ok. 23 passed; 0 failed; 0 skipped; finished in 37.96ms (46.72ms CPU time)

Ran 1 test suite in 39.48ms (37.96ms CPU time): 23 tests passed, 0 failed, 0 skipped (23 total tests)
```

## 7. Limitations of plain EIP-191 (why EIP-712 exists)

- The wallet shows the user an unreadable hex hash, not the fields being approved.
- The `0x45` message does not include the chain id or the contract address. The same voucher could be
  replayed on another chain or another deployment that trusts the same signer. Version `0x00` and
  EIP-712 (Assignment 12) solve this by putting the verifying contract (and, in 712, the chain id) into the hash.
