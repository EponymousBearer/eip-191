// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console} from "forge-std/Script.sol";
import {EIP191Verifier} from "../src/EIP191Verifier.sol";

/// @notice Verifier deploy karo. Trusted signer env variable SIGNER se aata hai,
///         na diya ho to deploy karne wala (msg.sender) hi signer ban jata hai.
contract DeployEIP191Verifier is Script {
    function run() external returns (EIP191Verifier verifier) {
        address trustedSigner = vm.envOr("SIGNER", msg.sender);
        vm.startBroadcast();
        verifier = new EIP191Verifier(trustedSigner);
        vm.stopBroadcast();
        console.log("EIP191Verifier deployed at:", address(verifier));
        console.log("Trusted signer:", trustedSigner);
    }
}
