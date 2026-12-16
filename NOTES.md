# Notes 11: EIP-191 (Signed Data Standard)

> Practical project: `11-eip-191/src/EIP191Verifier.sol`
> Tests: `forge test` (23 tests). Code walkthrough isi file ke aakhir mein hai.

**Signature** ka matlab: tum apni **private key** se kisi data pe "dastakhat" karte ho. Yeh kaam **off-chain** hota hai (wallet mein, **free**, koi gas nahi). Baad mein koi bhi, aur khaas taur pe smart contract, sirf **signature + data** dekh kar pata kar sakta hai ke **kis address** ne sign kiya tha. Private key kabhi share nahi hoti.

**EIP-191** batata hai ke sign karne se pehle data ko **kis format** mein rakhna hai, taake koi signed message kabhi **transaction** samajh kar use na ho sake.

---

## 1. Misaal (analogy): Bank ka cheque aur mohar

| Asal duniya | Hamara contract |
|---|---|
| Manager ek **voucher** pe dastakhat karta hai: "Ali ko 100 rupay do, voucher no. 1" | Backend `(to, amount, nonce)` pe sign karta hai |
| Voucher pe chhapa hota hai **"BANK VOUCHER"**, taake koi isay cheque ya stamp paper na samjhe | Prefix `"\x19Ethereum Signed Message:\n32"` |
| Cashier dastakhat match karta hai | `ecrecover` se signer nikala, `signer` se match kiya |
| Cashier voucher pe **"PAID"** ki mohar laga deta hai, dobara nahi chalega | `usedHashes[hash] = true` (replay protection) |
| Voucher pe Ali ka naam hai, Bilal le aaye to nahi milega | Hash mein `msg.sender` hai, kisi aur ke liye fail |
| Amount 100 se 1000 kar diya to dastakhat match nahi | Tampered message → ghalat signer → revert |

---

## 2. Key concepts

### 2.1 Off-chain sign, on-chain verify ⭐

| Step | Kahan | Gas? |
|---|---|---|
| 1. Data ka hash banao | Off-chain (ya contract ka `getMessageHash`) | Free |
| 2. Prefix laga kar dobara hash, phir private key se sign | Wallet (MetaMask `personal_sign`, `cast wallet sign`) | Free |
| 3. Signature + data contract ko bhejo | Transaction | Gas lagti hai |
| 4. Contract `ecrecover` se signer nikale aur check kare | On-chain | Gas lagti hai |

**Faida:** backend hazaron users ke liye vouchers bana sakta hai bina ek paisa gas diye. Sirf jo user claim kare woh gas deta hai. Whitelist, airdrop, gasless approvals, login ("Sign-In with Ethereum") sab isi pe chalte hain.

### 2.2 Prefix kyun? ⭐⭐

Agar wallet **raw hash** pe sign kar de, to attacker tumhe ek "message" dikha kar asal mein ek **transaction ka hash** sign karwa sakta hai, aur woh transaction tumhara paisa le jaye.

EIP-191 ka format:
```
0x19 ‖ version byte ‖ version ka data ‖ asal data
```
- `0x19` pehla byte hai. Koi bhi valid **RLP-encoded transaction 0x19 se shuru nahi hota**. Is liye signed message kabhi transaction nahi ban sakta.
- Version `0x45` = `"E"`, yani `"\x19" + "Ethereum Signed Message:\n"`. `\x19` ke baad "Ethereum..." ka "E" hi version byte hai.

| Version | Naam | Format |
|---|---|---|
| `0x45` ("E") | `personal_sign` ⭐ (hamara main) | `\x19Ethereum Signed Message:\n` + **length** + message |
| `0x00` | Intended validator | `0x19 ‖ 0x00 ‖ validator contract ka address ‖ data` |
| `0x01` | Structured data | EIP-712 (Assignment 12) |

`\n32` ka matlab: aage wala message **32 bytes** ka hai (kyunke hum hash sign kar rahe hain, aur keccak256 hash hamesha 32 bytes ka hota hai). Agar plain text "Hello" sign karo to `\n5Hello` hoga.

### 2.3 Signature ke 3 hisse: r, s, v ⭐

Ethereum (secp256k1 curve, ECDSA) ka signature **65 bytes** ka hota hai:

| Hissa | Size | Kaam |
|---|---|---|
| `r` | 32 bytes | Curve pe ek point ka x-coordinate (random `k` se bana) |
| `s` | 32 bytes | Private key + hash + `k` se bana hissa |
| `v` | 1 byte | Recovery id: 27 ya 28. Batata hai ke do mumkin public keys mein se kaun si sahi hai |

Order: `r ‖ s ‖ v`. Hum `abi.encodePacked(r, s, v)` se banate hain aur `splitSignature` mein tod dete hain.

### 2.4 `ecrecover` ⭐⭐

```solidity
address signer = ecrecover(hash, v, r, s);
```
- EVM ka built-in (precompile, address `0x01`). Hash + signature se **signer ka address** wapas deta hai.
- ⚠️ Ghalat signature pe **revert nahi karta**, balki `address(0)` deta hai. Is liye `address(0)` check **lazmi** hai, warna agar `signer` kabhi zero ho to har kachra signature pass ho jaye.

### 2.5 Replay attack aur nonce ⭐⭐

**Replay** = ek valid signature ko **dobara** (ya kisi aur jagah) chala dena. Signature to sahi hi rahega!

Bachao:
| Tareeqa | Hamare code mein |
|---|---|
| **Nonce** (har voucher ka alag number) | `getMessageHash(to, amount, nonce)` |
| **Used mapping** (jo chal gaya use mark karo) | `usedHashes[messageHash] = true` |
| **Caller ko hash mein daalo** | `claim` mein `to = msg.sender` |

Hum **hash** ko mark karte hain, **signature bytes** ko nahi. Wajah: neeche malleability dekho.

### 2.6 Signature malleability

ECDSA mein har signature `(r, s, v)` ka ek **jurwan** hota hai: `(r, n - s, v flip)`. Dono **ek hi** signer recover karte hain! Agar hum `usedSignatures[sig]` rakhte to attacker jurwan bana kar dobara claim kar leta.
- **Hal 1:** sirf "low s" (`s <= n/2`) maano. Hum `HALF_CURVE_ORDER` se check karte hain (OpenZeppelin `ECDSA` bhi yahi karta hai).
- **Hal 2:** replay ke liye **message hash** mark karo, signature nahi. Hum dono karte hain.

### 2.7 Version 0x00: intended validator

```
keccak256(0x19 ‖ 0x00 ‖ address(this) ‖ dataHash)
```
Is mein **validator contract ka address** hash ke andar hai. To yeh signature **sirf isi contract** pe chalega. Dusri deployment pe hash hi alag ban jata hai. (`personal_sign` mein contract address nahi hota, yahi us ki kamzori hai.)

### 2.8 EIP-191 (personal_sign) ki kamzoriyan → EIP-712 ki taraf

| Masla | Wajah |
|---|---|
| MetaMask mein user ko sirf `0xa233...` hex dikhta hai | Hum hash sign kar rahe hain, readable fields nahi |
| Dusri chain pe replay ho sakta hai | Hash mein `chainId` nahi |
| Dusre contract pe replay ho sakta hai (agar woh bhi isi signer ko maane) | Hash mein contract address nahi |

EIP-712 yeh teeno hal karta hai (Assignment 12).

---

## 3. Contract ka dhaancha

| Hissa | Naam | Kaam |
|---|---|---|
| immutable | `signer` | Trusted backend ka address (constructor mein set) |
| mapping | `balances[user]` | Claim kiye hue points (simple ledger) |
| mapping | `usedHashes[hash]` | Kaun sa voucher chal chuka |
| constant | `HALF_CURVE_ORDER` | Low-s check |
| Step functions | `getMessageHash` → `getEthSignedMessageHash` → `splitSignature` → `recoverSigner` → `verify` | Verification pipeline |
| Practical | `claim` | Voucher se points lo |
| Bonus | `getIntendedValidatorHash` | Version 0x00 |

---

## 4. Code walkthrough: EIP191Verifier.sol

### Part 1: State aur constructor
```solidity
address public immutable signer;
mapping(address => uint256) public balances;
mapping(bytes32 => bool) public usedHashes;

constructor(address _signer) {
    if (_signer == address(0)) revert ZeroAddress();
    signer = _signer;
}
```
- `immutable`: deploy pe ek dafa set, phir kabhi nahi badlega, aur sasta parhna.
- `address(0)` rokna zaroori: `ecrecover` fail hone pe `address(0)` deta hai, to agar `signer` zero hota to ghalat signature bhi "valid" ban sakta tha (hum `recoverSigner` mein bhi zero check karte hain, double safety).

### Part 2: getMessageHash (step 1)
```solidity
function getMessageHash(address to, uint256 amount, uint256 nonce) public pure returns (bytes32) {
    return keccak256(abi.encodePacked(to, amount, nonce));
}
```
- `abi.encodePacked` data ko tight jor deta hai: 20 bytes address + 32 bytes amount + 32 bytes nonce.
- `keccak256` us ka 32 byte hash banata hai. Yahi woh "message" hai jis pe sign hoga.
- ⚠️ `encodePacked` mein do **dynamic** types (jaise do `string`) saath ho to collision ho sakta hai (`"ab","c"` aur `"a","bc"` same). Hamare types fixed size hain, is liye safe.

### Part 3: getEthSignedMessageHash (step 2) ⭐
```solidity
function getEthSignedMessageHash(bytes32 messageHash) public pure returns (bytes32) {
    return keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", messageHash));
}
```
- Wallet bhi bilkul yahi karta hai. Is liye contract ko bhi yahi hash banana hai, warna recover hua address ghalat aayega.
- `\x19` = byte 0x19. `\n32` = newline + "32" (message ki length).

### Part 4: splitSignature (step 3)
```solidity
function splitSignature(bytes memory sig) public pure returns (bytes32 r, bytes32 s, uint8 v) {
    if (sig.length != 65) revert InvalidSignatureLength();
    assembly {
        r := mload(add(sig, 32))
        s := mload(add(sig, 64))
        v := byte(0, mload(add(sig, 96)))
    }
}
```
Line by line:
- Memory mein `bytes` ke **pehle 32 bytes = length** hoti hai, data us ke baad.
- `mload(add(sig, 32))` → length chhor kar agle 32 bytes = **r**.
- `mload(add(sig, 64))` → us ke baad 32 bytes = **s**.
- `mload(add(sig, 96))` 32 bytes parhta hai, magar `v` sirf **1 byte** hai, is liye `byte(0, ...)` se sirf pehla byte liya.
- Length 65 na ho to revert.

### Part 5: recoverSigner (step 4) ⭐
```solidity
function recoverSigner(bytes32 ethSignedMessageHash, bytes memory sig) public pure returns (address) {
    (bytes32 r, bytes32 s, uint8 v) = splitSignature(sig);
    if (uint256(s) > HALF_CURVE_ORDER) revert InvalidSignatureS();
    if (v != 27 && v != 28) revert InvalidSignatureV();
    address recovered = ecrecover(ethSignedMessageHash, v, r, s);
    if (recovered == address(0)) revert InvalidSigner();
    return recovered;
}
```
- Low-s check → malleable jurwan signature reject.
- `v` sirf 27 ya 28.
- `ecrecover` → address. Zero aaya to signature bekaar.

### Part 6: verify
```solidity
function verify(address expectedSigner, address to, uint256 amount, uint256 nonce, bytes memory sig) public pure returns (bool) {
    bytes32 messageHash = getMessageHash(to, amount, nonce);
    bytes32 ethSignedHash = getEthSignedMessageHash(messageHash);
    return recoverSigner(ethSignedHash, sig) == expectedSigner;
}
```
Poori pipeline ek jagah: hash → prefix → recover → compare. Data mein **ek bit** bhi badla to hash badal jata hai, recover **koi aur** address hota hai, aur `false`.

### Part 7: claim() ⭐⭐ (practical use)
```solidity
function claim(uint256 amount, uint256 nonce, bytes calldata sig) external {
    bytes32 messageHash = getMessageHash(msg.sender, amount, nonce);
    if (usedHashes[messageHash]) revert AlreadyClaimed();
    if (recoverSigner(getEthSignedMessageHash(messageHash), sig) != signer) revert InvalidSigner();

    usedHashes[messageHash] = true;
    balances[msg.sender] += amount;
    emit Claimed(msg.sender, amount, nonce);
}
```
Line by line:
1. Hash mein `to` ki jagah **`msg.sender`**. Bob, Alice ka voucher le aaye to hash Bob ke address se banega → signer match nahi → revert. Voucher **chori** nahi ho sakta.
2. `usedHashes` check → wahi voucher dobara = `AlreadyClaimed` (**replay** band).
3. Signer backend hona chahiye, warna `InvalidSigner`. Amount badla (tampering) to bhi yahi error.
4. **Pehle** mark, **phir** balance (CEI).
5. Naya voucher chahiye to backend **naye nonce** ke saath sign kare.

### Part 8: Version 0x00 helper
```solidity
function getIntendedValidatorHash(bytes32 dataHash) public view returns (bytes32) {
    return keccak256(abi.encodePacked(bytes1(0x19), bytes1(0x00), address(this), dataHash));
}
```
- `view` hai (pure nahi), kyunke `address(this)` parhta hai.
- Test dikhata hai ke do contracts ka hash **alag** hai, yani signature ek contract se dusre pe nahi ja sakta.

---

## 5. Tests mein signature kaise banta hai

```solidity
(address backend, uint256 backendKey) = makeAddrAndKey("backend");   // address + private key
bytes32 ethHash = verifier.getEthSignedMessageHash(verifier.getMessageHash(alice, 100, 1));
(uint8 v, bytes32 r, bytes32 s) = vm.sign(backendKey, ethHash);      // wallet ki tarah sign
bytes memory sig = abi.encodePacked(r, s, v);                        // 65 bytes
```
- `makeAddrAndKey("backend")` naam se ek private key aur address banata hai (sirf testing).
- `vm.sign(key, hash)` cheatcode **prefix nahi lagata**, is liye hum pehle khud `getEthSignedMessageHash` karte hain.
- `test_OffChainCastSignatureVerifies`: `cast wallet sign` se bahar bana signature contract ne sahi verify kiya. Saboot ke on-chain hashing wallet jaisi hai.

| Test | Kya prove hota hai |
|---|---|
| `test_VerifyValidSignature` | Sahi signer → true |
| `test_VerifyWrongSignerFails` | Kisi aur ki key → false |
| `test_VerifyTamperedMessageFails` | Amount ya address badla → false |
| `test_SignWithoutPrefixFails` | Prefix ke baghair sign kiya → false |
| `test_RevertWhen_ClaimReplay` ⭐ | Ek voucher do dafa → `AlreadyClaimed` |
| `test_RevertWhen_ClaimStolenVoucher` ⭐ | Bob ne Alice ka voucher use kiya → `InvalidSigner` |
| `test_RevertWhen_MalleableHighS` | Jurwan signature → `InvalidSignatureS` |
| `test_IntendedValidatorHashBindsContract` | Version 0x00 hash contract ke saath bandha hai |
| `testFuzz_SignAndVerify` | Random key / data pe 256 dafa sign + verify |

---

## 6. Aam ghaltiyan (common mistakes)

1. ⚠️ **Prefix bhool jana:** wallet prefix laga kar sign karta hai, contract bina prefix ke recover kare to address ghalat aayega.
2. ⚠️ **`ecrecover` ka `address(0)` check na karna.**
3. ⚠️ **Nonce / used mapping na rakhna** → ek voucher se baar baar claim (replay).
4. ⚠️ **Hash mein `msg.sender` na daalna** → koi bhi mempool se voucher utha kar khud claim kar le (front-running).
5. ⚠️ **Signature bytes ko "used" mark karna** → malleable jurwan se bypass. Hash mark karo.
6. ⚠️ **r, s, v ka order ghalat** → `abi.encodePacked(r, s, v)` hi standard hai (v aakhir mein).
7. ⚠️ Ghalat fehmi: "signature se private key pata chal jati hai". **Nahi.** Sirf **address** (public key) recover hota hai.
8. ⚠️ Ghalat fehmi: "sign karne pe gas lagti hai". **Nahi**, sign off-chain aur free hai. Gas sirf on-chain verify pe.
9. ⚠️ `personal_sign` mein chainId / contract address nahi → cross-chain replay mumkin. Is ka hal EIP-712.

---

## 7. Ek line mein yaad karo
- **Signature** = private key se off-chain dastakhat, free. **ecrecover** = on-chain se signer ka address.
- **EIP-191 format** = `0x19 ‖ version ‖ data`. `0x19` ki wajah se message kabhi transaction nahi ban sakta.
- **Version 0x45** = `"\x19Ethereum Signed Message:\n32"` + hash (`personal_sign`).
- **Version 0x00** = validator contract ka address bhi hash mein. **0x01** = EIP-712.
- **65 bytes** = `r (32) ‖ s (32) ‖ v (1)`, v = 27 ya 28.
- **ecrecover fail** = revert nahi, `address(0)`. Check lazmi.
- **Replay** = wahi signature dobara. Hal: **nonce + usedHashes**.
- **msg.sender hash mein** = voucher chori nahi ho sakta.
- **Malleability** = `(r, n-s)` jurwan. Hal: low-s check.
- **Tampering** = ek bit badla → hash badla → signer badla → fail.
