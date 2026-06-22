// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

/**
 * @title IRoleRegistry
 * @notice Role Registry Interface
 */
interface IRoleRegistry {
    // ============================================
    // Events
    // ============================================
    
    event RoleCreated(
        bytes32 indexed roleId, 
        string name, 
        bytes32[] permissions,
        address creator
    );
    
    event RoleUpdated(
        bytes32 indexed roleId, 
        bytes32[] newPermissions
    );
    
    event RoleDeactivated(bytes32 indexed roleId);
    event RoleActivated(bytes32 indexed roleId);
    
    event RoleAssigned(
        address indexed bondAddress, 
        address indexed account, 
        bytes32 indexed roleId
    );
      event RoleRevoked(
        address indexed bondAddress, 
        address indexed account, 
        bytes32 indexed roleId
    );    // ============================================
    // Role Management
    // ============================================
    
    function createRole(
        bytes32 roleId,
        string memory name,
        string memory description,
        bytes32[] memory permissions
    ) external;
    
    function updateRolePermissions(
        bytes32 roleId,
        bytes32[] memory newPermissions
    ) external;
    
    function deactivateRole(bytes32 roleId) external;    function activateRole(bytes32 roleId) external;    // ============================================
    // Role Assignment
    // ============================================
    
    function assignRole(address account, bytes32 roleId) external;
    
    function batchAssignRoles(
        address account,
        bytes32[] memory roleIds
    ) external;
    
    function assignRoleAcrossBonds(
        address[] memory bondAddresses,
        address account,
        bytes32 roleId
    ) external;
    
    function revokeRole(address account, bytes32 roleId) external;
    
    function batchRevokeRoles(
        address account,
        bytes32[] memory roleIds
    ) external;    // ============================================
    // Permission Queries
    // ============================================
    
    function hasPermission(
        address account,
        bytes32 permission
    ) external view returns (bool);
    
    function hasRoleInBond(
        address account,
        bytes32 roleId
    ) external view returns (bool);
    
    function getAccountRoles(
        address account
    ) external view returns (bytes32[] memory);
    
    function getRolePermissions(bytes32 roleId) external view returns (bytes32[] memory);
    
    function getRoleDefinition(bytes32 roleId)
        external
        view
        returns (
            string memory name,
            string memory description,
            bytes32[] memory permissions,
            bool isActive,
            uint256 createdAt,
            address creator
        );
    
    function getAllRoleIds() external view returns (bytes32[] memory);
    function getActiveRoleIds() external view returns (bytes32[] memory);    // ============================================
    // Permission Constants
    // ============================================
    
    function PERMISSION_MINT() external pure returns (bytes32);
    function PERMISSION_DISTRIBUTE() external pure returns (bytes32);
    function PERMISSION_REDEEM() external pure returns (bytes32);
    function PERMISSION_BATCH_REDEEM() external pure returns (bytes32);
    function PERMISSION_BURN() external pure returns (bytes32);
    function PERMISSION_SWAP() external pure returns (bytes32);
    function PERMISSION_FREEZE() external pure returns (bytes32);
    function PERMISSION_UNFREEZE() external pure returns (bytes32);
    function PERMISSION_FORCE_TRANSFER() external pure returns (bytes32);
    function PERMISSION_PAUSE() external pure returns (bytes32);
    function PERMISSION_UNPAUSE() external pure returns (bytes32);
    function PERMISSION_ADD_TO_WHITELIST() external pure returns (bytes32);
    function PERMISSION_REMOVE_FROM_WHITELIST() external pure returns (bytes32);
    function PERMISSION_BATCH_ADD_WHITELIST() external pure returns (bytes32);
    function PERMISSION_BATCH_REMOVE_WHITELIST() external pure returns (bytes32);
    function PERMISSION_SET_METADATA() external pure returns (bytes32);    function PERMISSION_SET_WHITELIST_REGISTRY() external pure returns (bytes32);
    function PERMISSION_TOGGLE_WHITELIST() external pure returns (bytes32);
}
