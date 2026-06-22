// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import "@openzeppelin/contracts-upgradeable/access/AccessControlEnumerableUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/security/PausableUpgradeable.sol";
import "../libraries/Permissions.sol";

/**
 * @title RoleRegistry
 * @notice Unified Role Permission Registry - Fixed Permissions + Custom Roles
 * @dev Simplified approach:
 *      - Permission: 20 fixed permissions defined by Permissions library
 *      - Role: Flexible custom definition, a combination of permissions
 *      - Assignment: Global role assignment (no longer bond-specific)
 */
contract RoleRegistry is 
    Initializable, 
    AccessControlEnumerableUpgradeable,
    PausableUpgradeable 
{
    // ============================================
    // System Admin Permission
    // ============================================
    bytes32 public constant REGISTRY_ADMIN_ROLE = keccak256("REGISTRY_ADMIN_ROLE");
    
    // ============================================
    // Custom Errors
    // ============================================
    
    error InvalidRoleId();
    error RoleAlreadyExists(bytes32 roleId);
    error EmptyRoleName();
    error NoPermissions();
    error InvalidPermission(bytes32 permission);
    error DuplicatePermission(bytes32 permission);
    error PermissionAlreadyRegistered(bytes32 permission);
    error PermissionNotRegistered(bytes32 permission);
    error RoleNotFound(bytes32 roleId);
    error RoleAlreadyActive(bytes32 roleId);
    error RoleAlreadyInactive(bytes32 roleId);
    error RoleDoesNotExist(bytes32 roleId);
    error InvalidAddress(address addr);
    error RoleNotActive(bytes32 roleId);
    error NotRegistryAdmin(address caller);
    error CannotRemoveLastAdmin();

    // ============================================
    // Data Structures
    // ============================================
    
    /**
     * @dev Permission definition structure
     */
    struct PermissionDefinition {
        string name;                    // Permission name
        string description;             // Permission description
        bool isActive;                  // Is active
        uint256 createdAt;              // Creation time
    }
    
    /**
     * @dev Role definition structure
     */
    struct RoleDefinition {
        string name;                    // Role name
        string description;             // Role description
        bytes32[] permissions;          // Permission list
        bool isActive;                  // Is active
        uint256 createdAt;              // Creation time
        address creator;                // Creator
    }
    
    // Permission registry: Permission ID -> PermissionDefinition
    mapping(bytes32 => PermissionDefinition) private _permissionDefinitions;
    
    // List of all registered permission IDs
    bytes32[] private _allPermissionIds;
    
    // Global role assignment: Role ID -> account -> hasRole (simplified: global effect, no longer bond-specific)
    mapping(bytes32 => mapping(address => bool)) private _globalRoleAssignments;
    
    // Role definition storage: Role ID -> RoleDefinition
    mapping(bytes32 => RoleDefinition) private _roleDefinitions;
    
    // List of all role IDs
    bytes32[] private _allRoleIds;
    
    // Permission -> list of roles containing this permission (reverse index for query optimization)
    mapping(bytes32 => bytes32[]) private _permissionToRoles;
    
    // ============================================
    // Events
    // ============================================
    
    event PermissionRegistered(
        bytes32 indexed permissionId,
        string name,
        string description
    );
    
    event PermissionDeactivated(
        bytes32 indexed permissionId
    );
    
    event PermissionActivated(
        bytes32 indexed permissionId
    );
    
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
    
    event RoleDeactivated(
        bytes32 indexed roleId
    );
    
    event RoleActivated(
        bytes32 indexed roleId
    );
    
    event RoleAssigned(
        address indexed bondAddress, 
        address indexed account, 
        bytes32 indexed roleId
    );
    
    event RoleRevoked(
        address indexed bondAddress, 
        address indexed account, 
        bytes32 indexed roleId
    );

    // ============================================
    // Modifiers
    // ============================================
    
    modifier onlyRegistryAdmin() {
        if (!hasRole(REGISTRY_ADMIN_ROLE, msg.sender)) {
            revert NotRegistryAdmin(msg.sender);
        }
        _;
    }

    // ============================================
    // Constructor
    // ============================================

    /// @custom:oz-upgrades-unsafe-allow constructor
    /// @dev KHA-26: Disable initializers on implementation contract to prevent unauthorized initialization
    constructor() {
        _disableInitializers();
    }

    // ============================================
    // Initialization
    // ============================================
    
    /**
     * @dev Initialize contract
     * @param admin Registry admin address
     */
    function initialize(address admin) public initializer {
        // KHA-29: Require non-zero admin to prevent permanently locked contract
        if (admin == address(0)) revert InvalidAddress(admin);
        
        __AccessControl_init();
        __Pausable_init();
        
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(REGISTRY_ADMIN_ROLE, admin);
        
        // Register predefined permissions (using Permissions library)
        _registerPredefinedPermissions();
    }
    
    /**
     * @dev Register all predefined permissions
     */
    function _registerPredefinedPermissions() private {
        bytes32[] memory allPerms = Permissions.getAllPermissions();
        string[20] memory names = [
            "PERMISSION_MINT",
            "PERMISSION_DISTRIBUTE", 
            "PERMISSION_REDEEM",
            "PERMISSION_BATCH_REDEEM",
            "PERMISSION_BURN",
            "PERMISSION_SWAP",
            "PERMISSION_FREEZE",
            "PERMISSION_UNFREEZE",
            "PERMISSION_FORCE_TRANSFER",
            "PERMISSION_PAUSE",
            "PERMISSION_UNPAUSE",
            "PERMISSION_ADD_TO_WHITELIST",
            "PERMISSION_REMOVE_FROM_WHITELIST",
            "PERMISSION_BATCH_ADD_WHITELIST",
            "PERMISSION_BATCH_REMOVE_WHITELIST",
            "PERMISSION_SET_METADATA",
            "PERMISSION_SET_WHITELIST_REGISTRY",
            "PERMISSION_TOGGLE_WHITELIST",
            "PERMISSION_CREATE_BOND",
            "PERMISSION_SET_FACTORY_IMPLEMENTATION"
        ];
        
        for (uint256 i = 0; i < allPerms.length; i++) {
            _registerPermissionInternal(allPerms[i], names[i], "");
        }
    }

    // ============================================
    // Permission Management Functions
    // ============================================
    
    /**
     * @dev Register new permission (public function for extension)
     * @param permissionId Permission unique identifier
     * @param name Permission name
     * @param description Permission description
     */
    function registerPermission(
        bytes32 permissionId,
        string memory name,
        string memory description
    ) external onlyRegistryAdmin {
        if (permissionId == bytes32(0)) revert InvalidPermission(permissionId);
        if (_permissionDefinitions[permissionId].createdAt > 0) {
            revert PermissionAlreadyRegistered(permissionId);
        }
        
        _registerPermissionInternal(permissionId, name, description);
    }
    
    /**
     * @dev Internal permission registration function
     */
    function _registerPermissionInternal(
        bytes32 permissionId,
        string memory name,
        string memory description
    ) private {
        _permissionDefinitions[permissionId] = PermissionDefinition({
            name: name,
            description: description,
            isActive: true,
            createdAt: block.timestamp
        });
        
        _allPermissionIds.push(permissionId);
        
        emit PermissionRegistered(permissionId, name, description);
    }
    
    /**
     * @dev Deactivate permission
     * @param permissionId Permission ID
     */
    function deactivatePermission(bytes32 permissionId) external onlyRegistryAdmin {
        if (_permissionDefinitions[permissionId].createdAt == 0) {
            revert PermissionNotRegistered(permissionId);
        }
        _permissionDefinitions[permissionId].isActive = false;
        emit PermissionDeactivated(permissionId);
    }
    
    /**
     * @dev Activate permission
     * @param permissionId Permission ID
     */
    function activatePermission(bytes32 permissionId) external onlyRegistryAdmin {
        if (_permissionDefinitions[permissionId].createdAt == 0) {
            revert PermissionNotRegistered(permissionId);
        }
        _permissionDefinitions[permissionId].isActive = true;
        emit PermissionActivated(permissionId);
    }

    // ============================================
    // Role Management Functions
    // ============================================
    
    /**
     * @dev Create custom role
     * @param roleId Role unique identifier (recommend using keccak256(name))
     * @param name Role name
     * @param description Role description
     * @param permissions Permission list (must be predefined PERMISSION_* constants, no duplicates allowed)
     */
    function createRole(
        bytes32 roleId,
        string memory name,
        string memory description,
        bytes32[] memory permissions
    ) external onlyRegistryAdmin whenNotPaused {
        if (roleId == bytes32(0)) revert InvalidRoleId();
        // KHA-08: Use createdAt to check if role exists (prevent ghost permissions on re-creation)
        if (_roleDefinitions[roleId].createdAt > 0) revert RoleAlreadyExists(roleId);
        if (bytes(name).length == 0) revert EmptyRoleName();
        if (permissions.length == 0) revert NoPermissions();
        
        // Verify all permissions are valid predefined permissions and check for duplicates
        for (uint256 i = 0; i < permissions.length; i++) {
            if (!_isValidPermission(permissions[i])) revert InvalidPermission(permissions[i]);
            // Check for duplicates (compare with all previous permissions)
            for (uint256 j = 0; j < i; j++) {
                if (permissions[j] == permissions[i]) revert DuplicatePermission(permissions[i]);
            }
        }
        
        // Create role definition
        _roleDefinitions[roleId] = RoleDefinition({
            name: name,
            description: description,
            permissions: permissions,
            isActive: true,
            createdAt: block.timestamp,
            creator: msg.sender
        });
        
        _allRoleIds.push(roleId);
        
        // Update reverse index
        _updatePermissionIndex(roleId, permissions);
        
        emit RoleCreated(roleId, name, permissions, msg.sender);
    }
    
    /**
     * @dev Update role permissions
     * @param roleId Role ID
     * @param newPermissions New permission list (no duplicates allowed)
     */
    function updateRolePermissions(
        bytes32 roleId,
        bytes32[] memory newPermissions
    ) external onlyRegistryAdmin whenNotPaused {
        if (!_roleDefinitions[roleId].isActive) revert RoleNotFound(roleId);
        if (newPermissions.length == 0) revert NoPermissions();
        
        // Validate permissions and check for duplicates
        for (uint256 i = 0; i < newPermissions.length; i++) {
            if (!_isValidPermission(newPermissions[i])) revert InvalidPermission(newPermissions[i]);
            // Check for duplicates (compare with all previous permissions)
            for (uint256 j = 0; j < i; j++) {
                if (newPermissions[j] == newPermissions[i]) revert DuplicatePermission(newPermissions[i]);
            }
        }
        
        // Clear old reverse index
        _clearPermissionIndex(roleId);
        
        // Update permissions
        _roleDefinitions[roleId].permissions = newPermissions;
        
        // Update new reverse index
        _updatePermissionIndex(roleId, newPermissions);
        
        emit RoleUpdated(roleId, newPermissions);
    }
    
    /**
     * @dev Deactivate role
     * @param roleId Role ID
     */
    function deactivateRole(bytes32 roleId) external onlyRegistryAdmin {
        if (_roleDefinitions[roleId].createdAt == 0) revert RoleDoesNotExist(roleId);
        if (!_roleDefinitions[roleId].isActive) revert RoleAlreadyInactive(roleId);
        _roleDefinitions[roleId].isActive = false;
        emit RoleDeactivated(roleId);
    }
    
    /**
     * @dev Activate role
     * @param roleId Role ID
     */
    function activateRole(bytes32 roleId) external onlyRegistryAdmin {
        if (_roleDefinitions[roleId].isActive) revert RoleAlreadyActive(roleId);
        if (_roleDefinitions[roleId].createdAt == 0) revert RoleDoesNotExist(roleId);
        _roleDefinitions[roleId].isActive = true;
        emit RoleActivated(roleId);
    }

    // ============================================
    // Role Assignment Functions
    // ============================================
    
    /**
     * @dev Assign role to account (global effect)
     * @param account Account address
     * @param roleId Role ID
     */
    function assignRole(
        address account,
        bytes32 roleId
    ) external onlyRegistryAdmin whenNotPaused {
        if (account == address(0)) revert InvalidAddress(account);
        if (!_roleDefinitions[roleId].isActive) revert RoleNotActive(roleId);
        
        // Global assignment: effective for all bonds
        _globalRoleAssignments[roleId][account] = true;
        
        emit RoleAssigned(address(0), account, roleId);
    }
    
    /**
     * @dev Batch assign roles (single account, multiple roles, global effect)
     * @param account Account address
     * @param roleIds Role ID list
     */
    function batchAssignRoles(
        address account,
        bytes32[] memory roleIds
    ) external onlyRegistryAdmin whenNotPaused {
        if (account == address(0)) revert InvalidAddress(account);
        
        for (uint256 i = 0; i < roleIds.length; i++) {
            if (!_roleDefinitions[roleIds[i]].isActive) revert RoleNotActive(roleIds[i]);
            _globalRoleAssignments[roleIds[i]][account] = true;
            emit RoleAssigned(address(0), account, roleIds[i]);
        }
    }
    
    /**
     * @dev Batch assign roles (across multiple Bonds)
     * @param bondAddresses Bond contract address list
     * @param account Account address
     * @param roleId Role ID
     */
    function assignRoleAcrossBonds(
        address[] memory bondAddresses,
        address account,
        bytes32 roleId
    ) external onlyRegistryAdmin whenNotPaused {
        if (account == address(0)) revert InvalidAddress(account);
        if (!_roleDefinitions[roleId].isActive) revert RoleNotActive(roleId);
        
        // Global assignment once is sufficient
        _globalRoleAssignments[roleId][account] = true;
        
        for (uint256 i = 0; i < bondAddresses.length; i++) {
            if (bondAddresses[i] == address(0)) revert InvalidAddress(bondAddresses[i]);
            emit RoleAssigned(bondAddresses[i], account, roleId);
        }
    }
    
    /**
     * @dev Revoke role (global)
     * @param account Account address
     * @param roleId Role ID
     */
    function revokeRole(
        address account,
        bytes32 roleId
    ) external onlyRegistryAdmin {
        _globalRoleAssignments[roleId][account] = false;
        emit RoleRevoked(address(0), account, roleId);
    }
    
    /**
     * @dev Batch revoke roles (global)
     * @param account Account address
     * @param roleIds Role ID list
     */
    function batchRevokeRoles(
        address account,
        bytes32[] memory roleIds
    ) external onlyRegistryAdmin {
        for (uint256 i = 0; i < roleIds.length; i++) {
            _globalRoleAssignments[roleIds[i]][account] = false;
            emit RoleRevoked(address(0), account, roleIds[i]);
        }
    }

    // ============================================
    // Permission Query Functions (Core)
    // ============================================
    
    /**
     * @dev Check if account has specified permission (global permission check)
     * @param account Account address
     * @param permission Permission identifier
     * @return Whether has permission
     */
    function hasPermission(
        address account,
        bytes32 permission
    ) public view returns (bool) {
        // Check if permission itself is active
        if (!_isValidPermission(permission)) {
            return false;
        }
        
        // Use reverse index, only iterate roles containing this permission
        bytes32[] memory rolesWithPermission = _permissionToRoles[permission];
        
        for (uint256 i = 0; i < rolesWithPermission.length; i++) {
            bytes32 roleId = rolesWithPermission[i];
            
            // Check if role is active
            if (!_roleDefinitions[roleId].isActive) {
                continue;
            }
            
            // Global role assignment
            if (_globalRoleAssignments[roleId][account]) {
                return true;
            }
        }
        
        return false;
    }
    
    /**
     * @dev Check if account has specified role (global)
     * @param account Account address
     * @param roleId Role ID
     * @return Whether has role
     */
    function hasRoleInBond(
        address account,
        bytes32 roleId
    ) public view returns (bool) {
        // Global role check
        return _globalRoleAssignments[roleId][account];
    }
    
    /**
     * @dev Get all roles of account (global)
     * @param account Account address
     * @return Role ID list
     */
    function getAccountRoles(
        address account
    ) external view returns (bytes32[] memory) {
        uint256 count = 0;
        
        // Count global roles
        for (uint256 i = 0; i < _allRoleIds.length; i++) {
            if (_globalRoleAssignments[_allRoleIds[i]][account]) {
                count++;
            }
        }
        
        // Populate result
        bytes32[] memory roles = new bytes32[](count);
        uint256 index = 0;
        for (uint256 i = 0; i < _allRoleIds.length; i++) {
            if (_globalRoleAssignments[_allRoleIds[i]][account]) {
                roles[index++] = _allRoleIds[i];
            }
        }
        
        return roles;
    }
    
    /**
     * @dev Get all permissions of role
     * @param roleId Role ID
     * @return Permission list
     */
    function getRolePermissions(bytes32 roleId) 
        external 
        view 
        returns (bytes32[] memory) 
    {
        if (_roleDefinitions[roleId].createdAt == 0) revert RoleDoesNotExist(roleId);
        return _roleDefinitions[roleId].permissions;
    }
    
    /**
     * @dev Get role definition
     * @param roleId Role ID
     */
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
        )
    {
        RoleDefinition memory role = _roleDefinitions[roleId];
        if (role.createdAt == 0) revert RoleDoesNotExist(roleId);
        
        return (
            role.name,
            role.description,
            role.permissions,
            role.isActive,
            role.createdAt,
            role.creator
        );
    }
    
    /**
     * @dev Get all role IDs
     */
    function getAllRoleIds() external view returns (bytes32[] memory) {
        return _allRoleIds;
    }
    
    /**
     * @dev Get all active role IDs
     */
    function getActiveRoleIds() external view returns (bytes32[] memory) {
        uint256 count = 0;
        
        // Count active roles
        for (uint256 i = 0; i < _allRoleIds.length; i++) {
            if (_roleDefinitions[_allRoleIds[i]].isActive) {
                count++;
            }
        }
        
        // Populate result
        bytes32[] memory activeRoles = new bytes32[](count);
        uint256 index = 0;
        for (uint256 i = 0; i < _allRoleIds.length; i++) {
            if (_roleDefinitions[_allRoleIds[i]].isActive) {
                activeRoles[index++] = _allRoleIds[i];
            }
        }
        
        return activeRoles;
    }

    // ============================================
    // Internal Helper Functions
    // ============================================
    
    /**
     * @dev Validate if permission is registered and active
     */
    function _isValidPermission(bytes32 permission) private view returns (bool) {
        return _permissionDefinitions[permission].createdAt > 0 && 
               _permissionDefinitions[permission].isActive;
    }
    
    /**
     * @dev Update permission reverse index
     * KHA-08: Check for duplicates before adding to prevent duplicate entries
     */
    function _updatePermissionIndex(bytes32 roleId, bytes32[] memory permissions) private {
        for (uint256 i = 0; i < permissions.length; i++) {
            bytes32[] storage roles = _permissionToRoles[permissions[i]];
            // Check if roleId already exists in the array
            bool exists = false;
            for (uint256 j = 0; j < roles.length; j++) {
                if (roles[j] == roleId) {
                    exists = true;
                    break;
                }
            }
            if (!exists) {
                roles.push(roleId);
            }
        }
    }
    
    /**
     * @dev Clear permission reverse index
     * KHA-08: Remove ALL occurrences of roleId instead of just the first one
     */
    function _clearPermissionIndex(bytes32 roleId) private {
        bytes32[] memory oldPermissions = _roleDefinitions[roleId].permissions;
        
        for (uint256 i = 0; i < oldPermissions.length; i++) {
            bytes32 permission = oldPermissions[i];
            bytes32[] storage roles = _permissionToRoles[permission];
            
            // Remove ALL occurrences of roleId from array (iterate backwards to handle removal safely)
            for (uint256 j = roles.length; j > 0; j--) {
                if (roles[j - 1] == roleId) {
                    roles[j - 1] = roles[roles.length - 1];
                    roles.pop();
                }
            }
        }
    }
    
    // ============================================
    // Permission Constant Accessors (proxy to Permissions library)
    // ============================================
    
    function PERMISSION_MINT() external pure returns (bytes32) { return Permissions.PERMISSION_MINT; }
    function PERMISSION_DISTRIBUTE() external pure returns (bytes32) { return Permissions.PERMISSION_DISTRIBUTE; }
    function PERMISSION_REDEEM() external pure returns (bytes32) { return Permissions.PERMISSION_REDEEM; }
    function PERMISSION_BATCH_REDEEM() external pure returns (bytes32) { return Permissions.PERMISSION_BATCH_REDEEM; }
    function PERMISSION_BURN() external pure returns (bytes32) { return Permissions.PERMISSION_BURN; }
    function PERMISSION_SWAP() external pure returns (bytes32) { return Permissions.PERMISSION_SWAP; }
    function PERMISSION_FREEZE() external pure returns (bytes32) { return Permissions.PERMISSION_FREEZE; }
    function PERMISSION_UNFREEZE() external pure returns (bytes32) { return Permissions.PERMISSION_UNFREEZE; }
    function PERMISSION_FORCE_TRANSFER() external pure returns (bytes32) { return Permissions.PERMISSION_FORCE_TRANSFER; }
    function PERMISSION_PAUSE() external pure returns (bytes32) { return Permissions.PERMISSION_PAUSE; }
    function PERMISSION_UNPAUSE() external pure returns (bytes32) { return Permissions.PERMISSION_UNPAUSE; }
    function PERMISSION_ADD_TO_WHITELIST() external pure returns (bytes32) { return Permissions.PERMISSION_ADD_TO_WHITELIST; }
    function PERMISSION_REMOVE_FROM_WHITELIST() external pure returns (bytes32) { return Permissions.PERMISSION_REMOVE_FROM_WHITELIST; }
    function PERMISSION_BATCH_ADD_WHITELIST() external pure returns (bytes32) { return Permissions.PERMISSION_BATCH_ADD_WHITELIST; }
    function PERMISSION_BATCH_REMOVE_WHITELIST() external pure returns (bytes32) { return Permissions.PERMISSION_BATCH_REMOVE_WHITELIST; }
    function PERMISSION_SET_METADATA() external pure returns (bytes32) { return Permissions.PERMISSION_SET_METADATA; }
    function PERMISSION_SET_WHITELIST_REGISTRY() external pure returns (bytes32) { return Permissions.PERMISSION_SET_WHITELIST_REGISTRY; }
    function PERMISSION_TOGGLE_WHITELIST() external pure returns (bytes32) { return Permissions.PERMISSION_TOGGLE_WHITELIST; }
    function PERMISSION_CREATE_BOND() external pure returns (bytes32) { return Permissions.PERMISSION_CREATE_BOND; }
    function PERMISSION_SET_FACTORY_IMPLEMENTATION() external pure returns (bytes32) { return Permissions.PERMISSION_SET_FACTORY_IMPLEMENTATION; }
    
    // ============================================
    // Admin Functions
    // ============================================
    
    /**
     * @dev Grant super admin permission (DEFAULT_ADMIN_ROLE)
     * @param account Address to grant permission to
     * @notice Only existing DEFAULT_ADMIN_ROLE holders can call this function
     * @notice This is the highest level permission, grant with caution
     */
    function grantDefaultAdmin(address account) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (account == address(0)) revert InvalidAddress(account);
        _grantRole(DEFAULT_ADMIN_ROLE, account);
    }
    
    /**
     * @dev Revoke super admin permission (DEFAULT_ADMIN_ROLE)
     * @param account Address to revoke permission from
     * @notice Ensure at least one DEFAULT_ADMIN_ROLE holder remains, otherwise contract will be unmanageable
     */
    function revokeDefaultAdmin(address account) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _revokeRole(DEFAULT_ADMIN_ROLE, account);
    }
    
    /**
     * @dev Check if address has super admin permission
     * @param account Address to check
     */
    function isDefaultAdmin(address account) external view returns (bool) {
        return hasRole(DEFAULT_ADMIN_ROLE, account);
    }
    
    /**
     * @dev Transfer super admin permission to new address (safe transfer)
     * @param newAdmin New super admin address
     * @notice This function first grants permission to new address, then revokes caller's permission
     * @notice Ensure new address is correct, otherwise you may lose control of the contract
     */
    function transferDefaultAdmin(address newAdmin) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (newAdmin == address(0)) revert InvalidAddress(newAdmin);
        if (newAdmin == msg.sender) revert InvalidAddress(newAdmin);
        
        // First grant permission to new admin
        _grantRole(DEFAULT_ADMIN_ROLE, newAdmin);
        // Then revoke current caller's permission
        _revokeRole(DEFAULT_ADMIN_ROLE, msg.sender);
    }
    
    /**
     * @dev Get count of all addresses with DEFAULT_ADMIN_ROLE
     * @return Number of addresses with super admin permission
     * @notice This function relies on OpenZeppelin's getRoleMemberCount
     */
    function getDefaultAdminCount() external view returns (uint256) {
        return getRoleMemberCount(DEFAULT_ADMIN_ROLE);
    }
    
    /**
     * @dev Get DEFAULT_ADMIN_ROLE holder address by index
     * @param index Index position
     * @return Admin address at the given index
     */
    function getDefaultAdminAt(uint256 index) external view returns (address) {
        return getRoleMember(DEFAULT_ADMIN_ROLE, index);
    }
    
    /**
     * @dev Grant registry admin permission
     * @param account Address to grant permission to
     */
    function grantRegistryAdmin(address account) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (account == address(0)) revert InvalidAddress(account);
        _grantRole(REGISTRY_ADMIN_ROLE, account);
    }
    
    /**
     * @dev Revoke registry admin permission
     * @param account Address to revoke permission from
     */
    function revokeRegistryAdmin(address account) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _revokeRole(REGISTRY_ADMIN_ROLE, account);
    }
    
    /**
     * @dev Check if address has registry admin permission
     * @param account Address to check
     */
    function isRegistryAdmin(address account) external view returns (bool) {
        return hasRole(REGISTRY_ADMIN_ROLE, account);
    }
    
    /**
     * @dev Pause contract
     */
    function pause() external onlyRegistryAdmin {
        _pause();
    }
    
    /**
     * @dev Unpause contract
     */
    function unpause() external onlyRegistryAdmin {
        _unpause();
    }
    
    // ============================================
    // Permission Query Functions (Additional)
    // ============================================
    
    /**
     * @dev Get all registered permission IDs
     */
    function getAllPermissionIds() external view returns (bytes32[] memory) {
        return _allPermissionIds;
    }
    
    /**
     * @dev Get permission definition
     * @param permissionId Permission ID
     */
    function getPermissionDefinition(bytes32 permissionId)
        external
        view
        returns (
            string memory name,
            string memory description,
            bool isActive,
            uint256 createdAt
        )
    {
        PermissionDefinition memory permission = _permissionDefinitions[permissionId];
        if (permission.createdAt == 0) revert PermissionNotRegistered(permissionId);
        
        return (
            permission.name,
            permission.description,
            permission.isActive,
            permission.createdAt
        );
    }
    
    /**
     * @dev Check if permission is registered
     * @param permissionId Permission ID
     */
    function isPermissionRegistered(bytes32 permissionId) external view returns (bool) {
        return _permissionDefinitions[permissionId].createdAt > 0;
    }

    // ============================================
    // Internal Overrides
    // ============================================

    /**
     * @dev Override _revokeRole to prevent removing the last DEFAULT_ADMIN_ROLE holder
     * @param role Role to revoke
     * @param account Account to revoke role from
     */
    function _revokeRole(bytes32 role, address account) internal virtual override {
        // Prevent removing the last DEFAULT_ADMIN_ROLE holder
        if (role == DEFAULT_ADMIN_ROLE) {
            if (getRoleMemberCount(DEFAULT_ADMIN_ROLE) <= 1 && hasRole(DEFAULT_ADMIN_ROLE, account)) {
                revert CannotRemoveLastAdmin();
            }
        }
        super._revokeRole(role, account);
    }
}
