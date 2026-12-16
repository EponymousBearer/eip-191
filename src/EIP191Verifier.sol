// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title EIP191Verifier
/// @notice EIP-191 (version 0x45, "personal_sign") signatures ko on-chain verify karta hai,
///         aur ek practical "claim" function deta hai jahan off-chain signer
///         kisi address ko (amount + nonce) ka haq deta hai.
contract EIP191Verifier {
    // ---------------- Custom errors ----------------
    error InvalidSignatureLength();
    error InvalidSignatureS();
    error InvalidSignatureV();
    error InvalidSigner();
    error AlreadyClaimed();
    error ZeroAddress();

    // ---------------- Events ----------------
    event Claimed(address indexed to, uint256 amount, uint256 nonce);

    // ---------------- State ----------------
    // Trusted off-chain signer (backend ka wallet). Sirf is ke signature maane jayenge.
    address public immutable signer;

    // Kis user ne kitne points claim kiye (simple internal ledger)
    mapping(address => uint256) public balances;

    // message hash => istemal ho chuka? (replay attack se bachao)
    mapping(bytes32 => bool) public usedHashes;

    // secp256k1 curve order ka aadha (n/2). Is se bara "s" malleable signature hai.
    uint256 private constant HALF_CURVE_ORDER = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    constructor(address _signer) {
        if (_signer == address(0)) revert ZeroAddress(); // signer zero hua to koi claim nahi ho sakega
        signer = _signer;
    }

    // ================= Step 1: message ka hash =================

    /// @notice Jis data pe sign hona hai us ka keccak256 hash (32 bytes).
    function getMessageHash(address to, uint256 amount, uint256 nonce) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(to, amount, nonce));
    }

    // ================= Step 2: EIP-191 prefix lagao =================

    /// @notice "\x19Ethereum Signed Message:\n32" + hash → phir dobara keccak256.
    /// @dev Wallet (MetaMask personal_sign / cast wallet sign) yahi karta hai.
    ///      0x19 pehla byte hai, "E" (0x45) version byte hai, "32" = hash ki length.
    function getEthSignedMessageHash(bytes32 messageHash) public pure returns (bytes32) {
        return keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", messageHash));
    }

    // ================= Step 3: signature se signer nikalo =================

    /// @notice 65 byte signature ko (r, s, v) mein todo.
    /// @dev Layout: r = pehle 32 bytes, s = agle 32 bytes, v = aakhri 1 byte.
    function splitSignature(bytes memory sig) public pure returns (bytes32 r, bytes32 s, uint8 v) {
        if (sig.length != 65) revert InvalidSignatureLength();
        assembly {
            // sig memory mein: pehle 32 bytes length hai, us ke baad data
            r := mload(add(sig, 32)) // bytes 0..31
            s := mload(add(sig, 64)) // bytes 32..63
            v := byte(0, mload(add(sig, 96))) // byte 64 (sirf pehla byte)
        }
    }

    /// @notice ecrecover se woh address nikalo jis ne sign kiya.
    function recoverSigner(bytes32 ethSignedMessageHash, bytes memory sig) public pure returns (address) {
        (bytes32 r, bytes32 s, uint8 v) = splitSignature(sig);

        // Malleability check: har signature ka ek "jurwan" (s' = n - s) bhi valid hota hai, us ko rok do
        if (uint256(s) > HALF_CURVE_ORDER) revert InvalidSignatureS();
        if (v != 27 && v != 28) revert InvalidSignatureV();

        address recovered = ecrecover(ethSignedMessageHash, v, r, s);
        if (recovered == address(0)) revert InvalidSigner(); // ghalat signature pe ecrecover 0 deta hai
        return recovered;
    }

    // ================= Step 4: verify =================

    /// @notice Kya `expectedSigner` ne hi (to, amount, nonce) pe sign kiya tha?
    function verify(address expectedSigner, address to, uint256 amount, uint256 nonce, bytes memory sig)
        public
        pure
        returns (bool)
    {
        bytes32 messageHash = getMessageHash(to, amount, nonce);
        bytes32 ethSignedHash = getEthSignedMessageHash(messageHash);
        return recoverSigner(ethSignedHash, sig) == expectedSigner;
    }

    // ================= Practical use: claim =================

    /// @notice User signer ka diya hua "voucher" (signature) laa kar apne points claim kare.
    /// @dev `to` hamesha msg.sender hai, is liye koi aur kisi ka voucher chura kar use nahi kar sakta.
    function claim(uint256 amount, uint256 nonce, bytes calldata sig) external {
        bytes32 messageHash = getMessageHash(msg.sender, amount, nonce);

        // Replay check: yahi voucher dobara nahi chalega
        if (usedHashes[messageHash]) revert AlreadyClaimed();

        // Signature backend signer ka hona chahiye
        if (recoverSigner(getEthSignedMessageHash(messageHash), sig) != signer) revert InvalidSigner();

        usedHashes[messageHash] = true; // pehle mark karo
        balances[msg.sender] += amount; // phir points do
        emit Claimed(msg.sender, amount, nonce);
    }

    // ================= Bonus: EIP-191 version 0x00 =================

    /// @notice Version 0x00 ("intended validator"): 0x19 ‖ 0x00 ‖ validator address ‖ data.
    /// @dev Is mein contract ka address hash ke andar hota hai, is liye signature sirf ISI contract pe chalega.
    function getIntendedValidatorHash(bytes32 dataHash) public view returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x19), bytes1(0x00), address(this), dataHash));
    }
}
