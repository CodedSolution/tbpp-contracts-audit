// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import "../interfaces/IWhitelistRegistry.sol";
import "../interfaces/IRoleRegistry.sol";
import "../libraries/Permissions.sol";

/**
 * @title WhitelistRegistry
 * @notice Shared KYC/AML whitelist registry for all bond tokens
 * @dev This contract manages a global whitelist that can be shared across multiple bonds.
 *      Access control is managed internally via RoleRegistry integration.
 *      TransparentProxy upgradeable contract - upgrade logic is handled by ProxyAdmin.
 * 
 * ARCHITECTURE:
 * - Shared Resource: One WhitelistRegistry serves multiple RegulatedBondTokens
 * - Permission Model: Uses RoleRegistry for fine-grained access control
 * - Role Hierarchy:
 *   - DEFAULT_ADMIN_ROLE: Can manage roles and configure RoleRegistry
 *   - Whitelist operations: Controlled via RoleRegistry permissions
 */
contract WhitelistRegistry is
    Initializable,
    AccessControlUpgradeable,
    IWhitelistRegistry
{
    // ============ Custom Errors ============
    error UnauthorizedMissingPermission(address caller, bytes32 permission);
    error RoleRegistryNotSet();

    // ============ Permissions ============
    // Reference permissions from Permissions library for clarity
    bytes32 public constant PERMISSION_ADD_TO_WHITELIST = Permissions.PERMISSION_ADD_TO_WHITELIST;
    bytes32 public constant PERMISSION_REMOVE_FROM_WHITELIST = Permissions.PERMISSION_REMOVE_FROM_WHITELIST;
    bytes32 public constant PERMISSION_BATCH_ADD_WHITELIST = Permissions.PERMISSION_BATCH_ADD_WHITELIST;
    bytes32 public constant PERMISSION_BATCH_REMOVE_WHITELIST = Permissions.PERMISSION_BATCH_REMOVE_WHITELIST;

    // ============ Constants ============
    /// @notice Maximum batch size for batch operations to prevent excessive gas consumption
    uint256 public constant MAX_BATCH_SIZE = 100;

    // ============ Storage ============

    /// @notice Mapping of whitelisted addresses
    mapping(address => bool) private _whitelist;

    /// @notice Array of all whitelisted addresses
    address[] private _whitelistedAddresses;

    /// @notice Mapping from address to its index in the array
    mapping(address => uint256) private _addressIndex;
    
    /// @notice RoleRegistry for unified permission management
    IRoleRegistry public roleRegistry;

    // ============ Storage Gap ============
    /// @notice Reserved storage space to allow for layout changes in future upgrades
    /// @dev Reduced from 50 to 47 after adding AccessControlUpgradeable (uses ~3 slots)
    uint256[47] private __gap;

    // ============ Events ============
    event RoleRegistryUpdated(address indexed oldRegistry, address indexed newRegistry);

    // ============ Modifiers ============

    modifier validAddress(address account) {
        if (account == address(0)) revert InvalidAddress(account);
        _;
    }

    /**
     * @dev Check if caller has permission via RoleRegistry
     * @param permission The specific permission to check (from Permissions library)
     */
    modifier requirePermission(bytes32 permission) {
        if (address(roleRegistry) == address(0)) {
            revert RoleRegistryNotSet();
        }
        if (!roleRegistry.hasPermission(msg.sender, permission)) {
            revert UnauthorizedMissingPermission(msg.sender, permission);
        }
        _;
    }

    // ============ Constructor ============

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }    // ============ Initializer ============

    /**
     * @notice Initialize the whitelist registry
     * @param roleRegistry_ RoleRegistry address for unified permission management (optional)
     * @param initialAdmin_ Address to receive DEFAULT_ADMIN_ROLE
     */
    function initialize(address roleRegistry_, address initialAdmin_) public initializer {
        // KHA-29: Require non-zero admin to prevent permanently locked contract
        if (initialAdmin_ == address(0)) revert InvalidAddress(initialAdmin_);
        
        __AccessControl_init();

        // Set RoleRegistry (optional - can use local AccessControl as fallback)
        if (roleRegistry_ != address(0)) {
            roleRegistry = IRoleRegistry(roleRegistry_);
        }

        // Grant admin role to initial admin
        _grantRole(DEFAULT_ADMIN_ROLE, initialAdmin_);
    }

    // ============ Configuration Functions ============

    /**
     * @notice Update the RoleRegistry address
     * @dev Only callable by DEFAULT_ADMIN_ROLE for system upgrades
     * @param newRoleRegistry The new RoleRegistry contract address
     */
    function setRoleRegistry(address newRoleRegistry) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (newRoleRegistry == address(0)) revert InvalidAddress(newRoleRegistry);
        // KHA-33: Skip if same address to avoid redundant state update and event
        if (newRoleRegistry == address(roleRegistry)) return;
        
        address oldRegistry = address(roleRegistry);
        roleRegistry = IRoleRegistry(newRoleRegistry);

        emit RoleRegistryUpdated(oldRegistry, newRoleRegistry);
    }

    // ============ External Functions ============

    /**
     * @inheritdoc IWhitelistRegistry
     */
    function addToWhitelist(address account) external override validAddress(account) requirePermission(PERMISSION_ADD_TO_WHITELIST) {
        if (_whitelist[account]) revert AlreadyWhitelisted(account);

        _whitelist[account] = true;
        _addressIndex[account] = _whitelistedAddresses.length;
        _whitelistedAddresses.push(account);
        emit AddressWhitelisted(account, msg.sender, block.timestamp);
    }

    /**
     * @inheritdoc IWhitelistRegistry
     */
    function removeFromWhitelist(address account) external override validAddress(account) requirePermission(PERMISSION_REMOVE_FROM_WHITELIST) {
        if (!_whitelist[account]) revert NotWhitelisted(account);

        _whitelist[account] = false;

        // Remove from array by swapping with last element
        uint256 indexToRemove = _addressIndex[account];
        uint256 lastIndex = _whitelistedAddresses.length - 1;

        if (indexToRemove != lastIndex) {
            address lastAddress = _whitelistedAddresses[lastIndex];
            _whitelistedAddresses[indexToRemove] = lastAddress;
            _addressIndex[lastAddress] = indexToRemove;
        }

        _whitelistedAddresses.pop();
        delete _addressIndex[account];
        emit AddressRemovedFromWhitelist(account, msg.sender, block.timestamp);
    }

    /**
     * @inheritdoc IWhitelistRegistry
     */
    function batchAddToWhitelist(address[] calldata accounts) external override requirePermission(PERMISSION_BATCH_ADD_WHITELIST) {
        if (accounts.length == 0) revert EmptyArray();
        if (accounts.length > MAX_BATCH_SIZE) {
            revert BatchSizeTooLarge(accounts.length, MAX_BATCH_SIZE);
        }

        uint256 addedCount = 0;

        for (uint256 i = 0; i < accounts.length; i++) {
            address account = accounts[i];

            if (account == address(0)) revert InvalidAddress(account);
            if (_whitelist[account]) continue; // Skip if already whitelisted

            _whitelist[account] = true;
            _addressIndex[account] = _whitelistedAddresses.length;
            _whitelistedAddresses.push(account);
            addedCount++;

            emit AddressWhitelisted(account, msg.sender, block.timestamp);
        }

        // Only emit batch event if at least one address was added
        if (addedCount > 0) {
            emit BatchWhitelisted(accounts, msg.sender, block.timestamp);
        }
    }

    /**
     * @inheritdoc IWhitelistRegistry
     */
    function batchRemoveFromWhitelist(address[] calldata accounts) external override requirePermission(PERMISSION_BATCH_REMOVE_WHITELIST) {
        if (accounts.length == 0) revert EmptyArray();
        if (accounts.length > MAX_BATCH_SIZE) {
            revert BatchSizeTooLarge(accounts.length, MAX_BATCH_SIZE);
        }

        for (uint256 i = 0; i < accounts.length; i++) {
            address account = accounts[i];

            if (account == address(0)) revert InvalidAddress(account);
            if (!_whitelist[account]) continue; // Skip if not whitelisted

            _whitelist[account] = false;

            // Remove from array
            uint256 indexToRemove = _addressIndex[account];
            uint256 lastIndex = _whitelistedAddresses.length - 1;

            if (indexToRemove != lastIndex) {
                address lastAddress = _whitelistedAddresses[lastIndex];
                _whitelistedAddresses[indexToRemove] = lastAddress;
                _addressIndex[lastAddress] = indexToRemove;
            }

            _whitelistedAddresses.pop();
            delete _addressIndex[account];

            emit AddressRemovedFromWhitelist(account, msg.sender, block.timestamp);
        }
    }

    // ============ View Functions ============

    /**
     * @inheritdoc IWhitelistRegistry
     */
    function isWhitelisted(address account) external view override returns (bool) {
        return _whitelist[account];
    }

    /**
     * @inheritdoc IWhitelistRegistry
     */
    function getWhitelistedAddresses() external view override returns (address[] memory) {
        return _whitelistedAddresses;
    }

    /**
     * @inheritdoc IWhitelistRegistry
     */
    function whitelistCount() external view override returns (uint256) {
        return _whitelistedAddresses.length;
    }
}
