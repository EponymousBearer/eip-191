// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {EIP191Verifier} from "../src/EIP191Verifier.sol";
import {DeployEIP191Verifier} from "../script/DeployEIP191Verifier.s.sol";

contract EIP191VerifierTest is Test {
    EIP191Verifier verifier;

    // makeAddrAndKey: naam se address + us ki private key (sirf testing ke liye)
    address backend;
    uint256 backendKey;
    address attacker;
    uint256 attackerKey;

    address alice = makeAddr("alice");
    address bob = makeAddr("bob");

    uint256 constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    event Claimed(address indexed to, uint256 amount, uint256 nonce);

    function setUp() public {
        (backend, backendKey) = makeAddrAndKey("backend");
        (attacker, attackerKey) = makeAddrAndKey("attacker");
        verifier = new EIP191Verifier(backend);
    }

    // helper: off-chain wallet ki tarah sign karo (prefix ke saath) aur 65 byte signature banao
    function _sign(uint256 pk, address to, uint256 amount, uint256 nonce) internal view returns (bytes memory) {
        bytes32 ethHash = verifier.getEthSignedMessageHash(verifier.getMessageHash(to, amount, nonce));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, ethHash);
        return abi.encodePacked(r, s, v); // r(32) ‖ s(32) ‖ v(1) = 65 bytes
    }

    function test_SignerIsSet() public view {
        assertEq(verifier.signer(), backend);
    }

    function test_RevertWhen_SignerZero() public {
        vm.expectRevert(EIP191Verifier.ZeroAddress.selector);
        new EIP191Verifier(address(0));
    }

    // ---------------- Hashing ----------------

    function test_GetMessageHash() public view {
        assertEq(verifier.getMessageHash(alice, 100, 1), keccak256(abi.encodePacked(alice, uint256(100), uint256(1))));
    }

    function test_EthSignedMessageHashHasPrefix() public view {
        bytes32 h = keccak256("hello");
        // 0x19 ‖ "Ethereum Signed Message:\n32" ‖ hash
        bytes32 expected = keccak256(bytes.concat(bytes1(0x19), bytes("Ethereum Signed Message:\n32"), h));
        assertEq(verifier.getEthSignedMessageHash(h), expected);
    }

    // ---------------- split / recover ----------------

    function test_SplitSignature() public view {
        bytes32 ethHash = verifier.getEthSignedMessageHash(keccak256("x"));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(backendKey, ethHash);
        (bytes32 r2, bytes32 s2, uint8 v2) = verifier.splitSignature(abi.encodePacked(r, s, v));
        assertEq(r2, r);
        assertEq(s2, s);
        assertEq(v2, v);
    }

    function test_RecoverSigner() public view {
        bytes memory sig = _sign(backendKey, alice, 100, 1);
        bytes32 ethHash = verifier.getEthSignedMessageHash(verifier.getMessageHash(alice, 100, 1));
        assertEq(verifier.recoverSigner(ethHash, sig), backend);
    }

    function test_RevertWhen_SignatureLengthWrong() public {
        vm.expectRevert(EIP191Verifier.InvalidSignatureLength.selector);
        verifier.splitSignature(hex"1234");
    }

    function test_RevertWhen_MalleableHighS() public {
        bytes32 ethHash = verifier.getEthSignedMessageHash(verifier.getMessageHash(alice, 100, 1));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(backendKey, ethHash);
        // "jurwan" signature: s' = n - s aur v flip. Math ke hisaab se yeh bhi valid hai, magar hum reject karte hain.
        bytes32 highS = bytes32(SECP256K1_N - uint256(s));
        uint8 flippedV = v == 27 ? 28 : 27;
        vm.expectRevert(EIP191Verifier.InvalidSignatureS.selector);
        verifier.recoverSigner(ethHash, abi.encodePacked(r, highS, flippedV));
    }

    function test_RevertWhen_InvalidV() public {
        bytes32 ethHash = verifier.getEthSignedMessageHash(keccak256("x"));
        (, bytes32 r, bytes32 s) = vm.sign(backendKey, ethHash);
        vm.expectRevert(EIP191Verifier.InvalidSignatureV.selector);
        verifier.recoverSigner(ethHash, abi.encodePacked(r, s, uint8(5)));
    }

    // ---------------- verify ----------------

    function test_VerifyValidSignature() public view {
        bytes memory sig = _sign(backendKey, alice, 100, 1);
        assertTrue(verifier.verify(backend, alice, 100, 1, sig));
    }

    function test_VerifyWrongSignerFails() public view {
        bytes memory sig = _sign(attackerKey, alice, 100, 1); // attacker ne sign kiya
        assertFalse(verifier.verify(backend, alice, 100, 1, sig));
    }

    function test_VerifyTamperedMessageFails() public view {
        bytes memory sig = _sign(backendKey, alice, 100, 1);
        assertFalse(verifier.verify(backend, alice, 1000, 1, sig)); // amount badal diya
        assertFalse(verifier.verify(backend, bob, 100, 1, sig)); // address badal diya
    }

    function test_SignWithoutPrefixFails() public view {
        // Agar koi raw hash pe (bina "\x19Ethereum Signed Message" ke) sign kare to verify fail
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(backendKey, verifier.getMessageHash(alice, 100, 1));
        assertFalse(verifier.verify(backend, alice, 100, 1, abi.encodePacked(r, s, v)));
    }

    function test_OffChainCastSignatureVerifies() public view {
        // Yeh signature contract se BAHAR `cast wallet sign` se bana tha (README dekho):
        // anvil ka pehla account (0xf39F...) ne (to=0x7099..., amount=100, nonce=1) pe sign kiya.
        address anvilSigner = 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266;
        address to = 0x70997970C51812dc3A010C7d01b50e0d17dc79C8;
        bytes memory sig =
            hex"4120f7153da92991ff30eccaf97a4d0cbef0480802f2c01006b86975a967655e3693b84a4c0c96b43e2a877b483268acc73eefb6179b2838673bfe370198a8bd1c";
        assertEq(
            verifier.getMessageHash(to, 100, 1), 0xa2339c0a8a08ddb4b90e343ee1a54127b724329550219cc4c5b8ea02c4a63420
        );
        assertTrue(verifier.verify(anvilSigner, to, 100, 1, sig));
    }

    // ---------------- claim ----------------

    function test_Claim() public {
        bytes memory sig = _sign(backendKey, alice, 100, 1);
        vm.expectEmit(true, false, false, true);
        emit Claimed(alice, 100, 1);
        vm.prank(alice);
        verifier.claim(100, 1, sig);

        assertEq(verifier.balances(alice), 100);
        assertTrue(verifier.usedHashes(verifier.getMessageHash(alice, 100, 1)));
    }

    function test_RevertWhen_ClaimReplay() public {
        bytes memory sig = _sign(backendKey, alice, 100, 1);
        vm.startPrank(alice);
        verifier.claim(100, 1, sig);
        vm.expectRevert(EIP191Verifier.AlreadyClaimed.selector);
        verifier.claim(100, 1, sig); // wahi voucher dobara
        vm.stopPrank();
    }

    function test_ClaimNewNonceWorks() public {
        vm.startPrank(alice);
        verifier.claim(100, 1, _sign(backendKey, alice, 100, 1));
        verifier.claim(50, 2, _sign(backendKey, alice, 50, 2)); // naya nonce = naya voucher
        vm.stopPrank();
        assertEq(verifier.balances(alice), 150);
    }

    function test_RevertWhen_ClaimWrongSigner() public {
        bytes memory sig = _sign(attackerKey, alice, 100, 1);
        vm.prank(alice);
        vm.expectRevert(EIP191Verifier.InvalidSigner.selector);
        verifier.claim(100, 1, sig);
    }

    function test_RevertWhen_ClaimTamperedAmount() public {
        bytes memory sig = _sign(backendKey, alice, 100, 1);
        vm.prank(alice);
        vm.expectRevert(EIP191Verifier.InvalidSigner.selector);
        verifier.claim(1_000_000, 1, sig); // amount barha diya
    }

    function test_RevertWhen_ClaimStolenVoucher() public {
        bytes memory sig = _sign(backendKey, alice, 100, 1); // voucher alice ka hai
        vm.prank(bob); // bob chura kar use kare
        vm.expectRevert(EIP191Verifier.InvalidSigner.selector);
        verifier.claim(100, 1, sig);
    }

    // ---------------- version 0x00 ----------------

    function test_IntendedValidatorHashBindsContract() public {
        EIP191Verifier other = new EIP191Verifier(backend);
        bytes32 data = keccak256("data");
        bytes32 expected = keccak256(abi.encodePacked(bytes1(0x19), bytes1(0x00), address(verifier), data));
        assertEq(verifier.getIntendedValidatorHash(data), expected);
        // dusre contract ka hash alag → ek contract ka signature dusre pe nahi chalega
        assertTrue(verifier.getIntendedValidatorHash(data) != other.getIntendedValidatorHash(data));
    }

    // ---------------- Fuzz ----------------

    function testFuzz_SignAndVerify(uint256 pk, address to, uint256 amount, uint256 nonce) public view {
        pk = bound(pk, 1, SECP256K1_N - 1); // valid private key range
        address who = vm.addr(pk);
        bytes memory sig = _sign(pk, to, amount, nonce);
        assertTrue(verifier.verify(who, to, amount, nonce, sig));
        assertFalse(verifier.verify(who, to, amount ^ 1, nonce, sig)); // tampered
    }

    // ---------------- Deploy script ----------------

    function test_DeployScript() public {
        DeployEIP191Verifier deployer = new DeployEIP191Verifier();
        EIP191Verifier deployed = deployer.run();
        assertTrue(address(deployed) != address(0));
        assertTrue(deployed.signer() != address(0));
    }
}
