// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

// Permission constants library - Single source of truth
library Permissions {
    // Bond Lifecycle Permissions (6)
    bytes32 internal constant PERMISSION_MINT = keccak256("PERMISSION_MINT");
    bytes32 internal constant PERMISSION_DISTRIBUTE = keccak256("PERMISSION_DISTRIBUTE");
    bytes32 internal constant PERMISSION_REDEEM = keccak256("PERMISSION_REDEEM");
    bytes32 internal constant PERMISSION_BATCH_REDEEM = keccak256("PERMISSION_BATCH_REDEEM");
    bytes32 internal constant PERMISSION_BURN = keccak256("PERMISSION_BURN");
    bytes32 internal constant PERMISSION_SWAP = keccak256("PERMISSION_SWAP");

    // Regulatory Permissions (5)
    bytes32 internal constant PERMISSION_FREEZE = keccak256("PERMISSION_FREEZE");
    bytes32 internal constant PERMISSION_UNFREEZE = keccak256("PERMISSION_UNFREEZE");
    bytes32 internal constant PERMISSION_FORCE_TRANSFER = keccak256("PERMISSION_FORCE_TRANSFER");
    bytes32 internal constant PERMISSION_PAUSE = keccak256("PERMISSION_PAUSE");
    bytes32 internal constant PERMISSION_UNPAUSE = keccak256("PERMISSION_UNPAUSE");

    // Whitelist Management Permissions (4)
    bytes32 internal constant PERMISSION_ADD_TO_WHITELIST = keccak256("PERMISSION_ADD_TO_WHITELIST");
    bytes32 internal constant PERMISSION_REMOVE_FROM_WHITELIST = keccak256("PERMISSION_REMOVE_FROM_WHITELIST");
    bytes32 internal constant PERMISSION_BATCH_ADD_WHITELIST = keccak256("PERMISSION_BATCH_ADD_WHITELIST");
    bytes32 internal constant PERMISSION_BATCH_REMOVE_WHITELIST = keccak256("PERMISSION_BATCH_REMOVE_WHITELIST");

    // Configuration Permissions (3)
    bytes32 internal constant PERMISSION_SET_METADATA = keccak256("PERMISSION_SET_METADATA");
    bytes32 internal constant PERMISSION_SET_WHITELIST_REGISTRY = keccak256("PERMISSION_SET_WHITELIST_REGISTRY");
    bytes32 internal constant PERMISSION_TOGGLE_WHITELIST = keccak256("PERMISSION_TOGGLE_WHITELIST");

    // Factory/Platform Permissions (2)
    bytes32 internal constant PERMISSION_CREATE_BOND = keccak256("PERMISSION_CREATE_BOND");
    bytes32 internal constant PERMISSION_SET_FACTORY_IMPLEMENTATION = keccak256("PERMISSION_SET_FACTORY_IMPLEMENTATION");

    // Returns all permissions list (20 total)
    function getAllPermissions() internal pure returns (bytes32[] memory list) {
        list = new bytes32[](20);
        uint256 i = 0;
        list[i++] = PERMISSION_MINT;
        list[i++] = PERMISSION_DISTRIBUTE;
        list[i++] = PERMISSION_REDEEM;
        list[i++] = PERMISSION_BATCH_REDEEM;
        list[i++] = PERMISSION_BURN;
        list[i++] = PERMISSION_SWAP;

        list[i++] = PERMISSION_FREEZE;
        list[i++] = PERMISSION_UNFREEZE;
        list[i++] = PERMISSION_FORCE_TRANSFER;
        list[i++] = PERMISSION_PAUSE;
        list[i++] = PERMISSION_UNPAUSE;

        list[i++] = PERMISSION_ADD_TO_WHITELIST;
        list[i++] = PERMISSION_REMOVE_FROM_WHITELIST;
        list[i++] = PERMISSION_BATCH_ADD_WHITELIST;
        list[i++] = PERMISSION_BATCH_REMOVE_WHITELIST;

        list[i++] = PERMISSION_SET_METADATA;
        list[i++] = PERMISSION_SET_WHITELIST_REGISTRY;
        list[i++] = PERMISSION_TOGGLE_WHITELIST;

        list[i++] = PERMISSION_CREATE_BOND;
        list[i++] = PERMISSION_SET_FACTORY_IMPLEMENTATION;
    }
}
