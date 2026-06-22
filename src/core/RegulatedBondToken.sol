// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import "@openzeppelin/contracts-upgradeable/token/ERC20/ERC20Upgradeable.sol";
import "@openzeppelin/contracts-upgradeable/security/PausableUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/security/ReentrancyGuardUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import "@openzeppelin/contracts/access/IAccessControl.sol";
import "@openzeppelin/contracts-upgradeable/token/ERC20/IERC20Upgradeable.sol";
import "@openzeppelin/contracts-upgradeable/token/ERC20/extensions/IERC20MetadataUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/token/ERC20/utils/SafeERC20Upgradeable.sol";
import "../interfaces/IRegulatedBondToken.sol";
import "../interfaces/IWhitelistRegistry.sol";
import "../interfaces/IRoleRegistry.sol";
import "../libraries/Permissions.sol";

/**
 * @title RegulatedBondToken
 * @notice ERC-7943 compliant regulated bond token with TransparentProxy upgradeability
 * @dev Implements full bond lifecycle management with regulatory controls
 *      Upgrade logic is handled by ProxyAdmin, not in this contract
 */
contract RegulatedBondToken is
    Initializable,
    ERC20Upgradeable,
    PausableUpgradeable,
    ReentrancyGuardUpgradeable,
    IRegulatedBondToken
{
    using SafeERC20Upgradeable for IERC20Upgradeable;

    // ============ Permission Library ============
    // Reference all permission constants from Permissions library to avoid duplicate definitions
    
    // Bond Lifecycle Permissions (6)
    bytes32 public constant PERMISSION_MINT = Permissions.PERMISSION_MINT;
    bytes32 public constant PERMISSION_DISTRIBUTE = Permissions.PERMISSION_DISTRIBUTE;
    bytes32 public constant PERMISSION_REDEEM = Permissions.PERMISSION_REDEEM;
    bytes32 public constant PERMISSION_BATCH_REDEEM = Permissions.PERMISSION_BATCH_REDEEM;
    bytes32 public constant PERMISSION_BURN = Permissions.PERMISSION_BURN;
    bytes32 public constant PERMISSION_SWAP = Permissions.PERMISSION_SWAP;

    // Regulatory Permissions (5)
    bytes32 public constant PERMISSION_FREEZE = Permissions.PERMISSION_FREEZE;
    bytes32 public constant PERMISSION_UNFREEZE = Permissions.PERMISSION_UNFREEZE;
    bytes32 public constant PERMISSION_FORCE_TRANSFER = Permissions.PERMISSION_FORCE_TRANSFER;
    bytes32 public constant PERMISSION_PAUSE = Permissions.PERMISSION_PAUSE;
    bytes32 public constant PERMISSION_UNPAUSE = Permissions.PERMISSION_UNPAUSE;

    // Configuration Permissions (3)
    bytes32 public constant PERMISSION_SET_METADATA = Permissions.PERMISSION_SET_METADATA;
    bytes32 public constant PERMISSION_SET_WHITELIST_REGISTRY = Permissions.PERMISSION_SET_WHITELIST_REGISTRY;
    bytes32 public constant PERMISSION_TOGGLE_WHITELIST = Permissions.PERMISSION_TOGGLE_WHITELIST;
    
    // ============ Constants ============
    /// @notice Maximum batch size for batch operations to prevent excessive gas consumption
    uint256 public constant MAX_BATCH_SIZE = 100;

    /// @notice Minimum amount required for bond issuance to prevent dust issues
    uint256 public constant MIN_ISSUE_AMOUNT = 1;

    /// @notice Maximum metadata array size to prevent excessive gas consumption
    uint256 public constant MAX_METADATA_SIZE = 100;

    // ============ Storage ============
    /// @notice Unified role permission registry
    IRoleRegistry public roleRegistry;
    
    /// @notice Address of the bond issuer
    address private _issuer;

    /// @notice Maximum supply (0 = infinite)
    uint256 private _maxSupply;

    /// @notice Token decimals (0-18)
    uint8 private _decimals;

    /// @notice Total amount redeemed
    uint256 private _totalRedeemed;

    /// @notice Whitelist registry reference (required)
    IWhitelistRegistry public whitelistRegistry;

    /// @notice Mapping of frozen accounts
    mapping(address => bool) private _frozenAccounts;

    /// @notice Mapping of bond metadata (flexible key-value storage)
    mapping(string => string) private _metadata;

    /// @notice Whether whitelist enforcement is enabled
    bool public whitelistEnabled;

    /// @notice Flag to indicate if current transfer is a forced transfer
    bool private _isForceTransfer;

    /// @notice Counter for generating unique transfer IDs
    uint256 private _transferCounter;

    // ============ Storage Gap ============
    /// @notice Reserved storage space to allow for layout changes in future upgrades
    /// @dev Reduces this number when adding new storage variables (e.g., uint256[48] if adding 2 variables)
    /// @dev Reduced from 50 to 49 after adding _transferCounter
    /// @dev Reduced from 49 to 48 after adding roleRegistry (uses 1 slot)
    /// @dev KHA-32: Removed unused _transferTimestamps mapping, gap stays at 48 (mapping doesn't use numbered slots)
    uint256[48] private __gap;

    // ============ Events ============
    // Events are defined in IRegulatedBondToken interface

    // ============ Custom Errors ============
    error UnauthorizedMissingPermission(address caller, bytes32 permission);
    error RoleRegistryNotSet();

    // ============ Modifiers ============
    /**
     * @dev Check if the caller has the specified permission (via RoleRegistry)
     * @param permission Permission identifier
     */
    modifier requirePermission(bytes32 permission) {
        if (address(roleRegistry) == address(0)) revert RoleRegistryNotSet();
        if (!roleRegistry.hasPermission(msg.sender, permission)) {
            revert UnauthorizedMissingPermission(msg.sender, permission);
        }
        _;
    }

    // ============ Constructor ============
    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    // ============ Initializer ============
    /**
     * @notice Initialize the bond token (does not mint tokens)
     * @dev Following industry standards: initialization is separate from issuance
     *      Tokens must be explicitly issued via the issue() function after regulatory approval
     * @param name_ Token name
     * @param symbol_ Token symbol
     * @param decimals_ Token decimals (0-18)
     * @param issuer_ Issuer address
     * @param maxSupply_ Maximum supply (0 = infinite)
     * @param whitelistRegistry_ Whitelist registry address (required)
     * @param whitelistEnabled_ Whether to enforce whitelist
     * @param roleRegistry_ RoleRegistry address for unified permission management
     * @param metadataKeys_ Array of metadata keys
     * @param metadataValues_ Array of metadata values (must match keys length)
     */
    function initialize(
        string memory name_,
        string memory symbol_,
        uint8 decimals_,
        address issuer_,
        uint256 maxSupply_,
        address whitelistRegistry_,
        bool whitelistEnabled_,
        address roleRegistry_,
        string[] memory metadataKeys_,
        string[] memory metadataValues_
    ) public initializer {
        __ERC20_init(name_, symbol_);
        __Pausable_init();
        __ReentrancyGuard_init();
        
        if (issuer_ == address(0)) revert InvalidAddress(issuer_);
        if (whitelistRegistry_ == address(0)) revert InvalidAddress(whitelistRegistry_);
        if (roleRegistry_ == address(0)) revert InvalidAddress(roleRegistry_);
        if (decimals_ > 18) revert InvalidAmount(decimals_);
        if (metadataKeys_.length != metadataValues_.length) {
            revert ArrayLengthMismatch(metadataKeys_.length, metadataValues_.length);
        }

        // Set RoleRegistry (unified permission management)
        roleRegistry = IRoleRegistry(roleRegistry_);

        _issuer = issuer_;
        _maxSupply = maxSupply_;
        _decimals = decimals_;
        whitelistEnabled = whitelistEnabled_;

        // Set whitelist (required)
        whitelistRegistry = IWhitelistRegistry(whitelistRegistry_); 

        // Set bond metadata
        for (uint256 i = 0; i < metadataKeys_.length; i++) {
            _metadata[metadataKeys_[i]] = metadataValues_[i];
            emit MetadataUpdated(metadataKeys_[i], metadataValues_[i], block.timestamp);
        }

    // Note: Bonds are NOT minted during initialization
        // Call mint() after obtaining regulatory approval
    }

    // ============ Bond Lifecycle Functions ============
    /**
     * @inheritdoc IRegulatedBondToken
     */
    function mint(address to, uint256 amount, string[] calldata metadataKeys, string[] calldata metadataValues) external override requirePermission(PERMISSION_MINT) {
        if (to == address(0)) revert InvalidAddress(to);
        if (amount == 0) revert InvalidAmount(amount);
        // KHA-19: Removed redundant checks:
        // - `amount < MIN_ISSUE_AMOUNT` is redundant since MIN_ISSUE_AMOUNT=1 and amount!=0 already enforced
        // - `_maxSupply > 0 && amount > _maxSupply` is redundant since _beforeTokenTransfer already checks totalSupply + amount
        if (metadataKeys.length != metadataValues.length) revert InvalidMetadata();
        if (metadataKeys.length > MAX_METADATA_SIZE) revert MetadataTooLarge(metadataKeys.length, MAX_METADATA_SIZE);

        _mint(to, amount);

        emit BondMinted(to, amount, metadataKeys, metadataValues, block.timestamp);
    }

    /**
     * @inheritdoc IRegulatedBondToken
     */
    function distribute(address[] calldata recipients, uint256[] calldata amounts, string[] calldata metadataKeys, string[] calldata metadataValues)
        external
        override
        requirePermission(PERMISSION_DISTRIBUTE)
        nonReentrant
    {
        if (recipients.length != amounts.length) revert InvalidAmount(0);
        if (recipients.length == 0) revert InvalidAmount(0);
        if (recipients.length > MAX_BATCH_SIZE) {
            revert BatchSizeTooLarge(recipients.length, MAX_BATCH_SIZE);
        }
        if (metadataKeys.length != metadataValues.length) revert InvalidMetadata();
        if (metadataKeys.length > MAX_METADATA_SIZE) revert MetadataTooLarge(metadataKeys.length, MAX_METADATA_SIZE);

        // Check for duplicate recipients
        for (uint256 i = 0; i < recipients.length; i++) {
            if (recipients[i] == address(0)) revert InvalidAddress(recipients[i]);
            if (amounts[i] == 0) revert InvalidAmount(amounts[i]);

            // Check for duplicates in remaining array
            for (uint256 j = i + 1; j < recipients.length; j++) {
                if (recipients[i] == recipients[j]) {
                    revert DuplicateAddress(recipients[i]);
                }
            }
        }

        uint256 totalAmount = 0;
        for (uint256 i = 0; i < recipients.length; i++) {
            _transfer(_issuer, recipients[i], amounts[i]);
            totalAmount += amounts[i];
        }

        emit BondDistributed(_issuer, recipients, amounts, metadataKeys, metadataValues, totalAmount);
    }

    /**
     * @inheritdoc IRegulatedBondToken
     */
    function redeem(address holder, uint256 amount, string[] calldata metadataKeys, string[] calldata metadataValues) external override requirePermission(PERMISSION_REDEEM) {
        if (holder == address(0)) revert InvalidAddress(holder);
        if (amount == 0) revert InvalidAmount(amount);
        if (metadataKeys.length != metadataValues.length) revert InvalidMetadata();
        if (metadataKeys.length > MAX_METADATA_SIZE) revert MetadataTooLarge(metadataKeys.length, MAX_METADATA_SIZE);

        _burn(holder, amount);
        _totalRedeemed += amount;

        emit BondRedeemed(holder, amount, metadataKeys, metadataValues, block.timestamp);
    }

    /**
     * @inheritdoc IRegulatedBondToken
     */
    function batchRedeem(address[] calldata holders, uint256[] calldata amounts)
        external
        override
        requirePermission(PERMISSION_BATCH_REDEEM)
    {
        if (holders.length != amounts.length) {
            revert ArrayLengthMismatch(holders.length, amounts.length);
        }
        if (holders.length == 0) {
            revert InvalidAmount(0);
        }
        if (holders.length > MAX_BATCH_SIZE) {
            revert BatchSizeTooLarge(holders.length, MAX_BATCH_SIZE);
        }

        uint256 totalAmount = 0;

        for (uint256 i = 0; i < holders.length; i++) {
            address holder = holders[i];
            uint256 amount = amounts[i];

            if (holder == address(0)) {
                revert InvalidAddress(holder);
            }
            if (amount == 0) {
                revert InvalidAmount(amount);
            }

            _burn(holder, amount);
            _totalRedeemed += amount;
            totalAmount += amount;

            // Emit with empty metadata for batch operations
            string[] memory emptyKeys = new string[](0);
            string[] memory emptyValues = new string[](0);
            emit BondRedeemed(holder, amount, emptyKeys, emptyValues, block.timestamp);
        }
        emit BatchRedeemed(holders.length, totalAmount, msg.sender, block.timestamp);
    }

    /**
     * @inheritdoc IRegulatedBondToken
     */
    function burn(address from, uint256 amount, string[] calldata metadataKeys, string[] calldata metadataValues) external override requirePermission(PERMISSION_BURN) {
        if (from == address(0)) revert InvalidAddress(from);
        if (amount == 0) revert InvalidAmount(amount);
        if (metadataKeys.length != metadataValues.length) revert InvalidMetadata();
        if (metadataKeys.length > MAX_METADATA_SIZE) revert MetadataTooLarge(metadataKeys.length, MAX_METADATA_SIZE);
        
        _burn(from, amount);
        
        emit BondBurned(from, amount, metadataKeys, metadataValues, block.timestamp);
    }

    // ============ Regulatory Functions ============

    /**
     * @inheritdoc IRegulatedBondToken
     */
    function freeze(address account, string calldata reason) external override requirePermission(PERMISSION_FREEZE) {
        if (account == address(0)) revert InvalidAddress(account);
        _frozenAccounts[account] = true;
        emit AccountFrozenEvent(account, msg.sender, reason);
    }

    /**
     * @inheritdoc IRegulatedBondToken
     */
    function unfreeze(address account) external override requirePermission(PERMISSION_UNFREEZE) {
        if (account == address(0)) revert InvalidAddress(account);
        _frozenAccounts[account] = false;
        emit AccountUnfrozenEvent(account, msg.sender);
    }

    /**
     * @inheritdoc IRegulatedBondToken
     * @dev Transfer tokens with metadata support. Similar to standard ERC20 transfer
     *      but emits additional SubTransfer event with metadata for off-chain tracking.
     */
    function subTransfer(address to, uint256 amount, string[] calldata metadataKeys, string[] calldata metadataValues)
        external
        override
        nonReentrant
        returns (bool)
    {
        if (to == address(0)) revert InvalidAddress(to);
        if (amount == 0) revert InvalidAmount(amount);
        if (metadataKeys.length != metadataValues.length) revert InvalidMetadata();
        if (metadataKeys.length > MAX_METADATA_SIZE) revert MetadataTooLarge(metadataKeys.length, MAX_METADATA_SIZE);

        _transfer(msg.sender, to, amount);

        emit SubTransfer(msg.sender, to, amount, metadataKeys, metadataValues);

        return true;
    }

    /**
     * @inheritdoc IRegulatedBondToken
     * @dev Forced transfers bypass whitelist and compliance checks but still respect pause and frozen status
     */
    function forceTransfer(address from, address to, uint256 amount, string calldata reason, string[] calldata metadataKeys, string[] calldata metadataValues)
        external
        override
        requirePermission(PERMISSION_FORCE_TRANSFER)
    {
        if (from == address(0) || to == address(0)) revert InvalidAddress(from);
        if (amount == 0) revert InvalidAmount(amount);
        if (metadataKeys.length != metadataValues.length) revert InvalidMetadata();
        if (metadataKeys.length > MAX_METADATA_SIZE) revert MetadataTooLarge(metadataKeys.length, MAX_METADATA_SIZE);
        
        // Set flag to bypass compliance checks
        _isForceTransfer = true;
        _transfer(from, to, amount);
        _isForceTransfer = false;
        
        // Increment counter for unique transfer ID
        _transferCounter++;

        emit ForcedTransfer(from, to, amount, msg.sender, reason, metadataKeys, metadataValues, _transferCounter);
    }
    /**
     * @inheritdoc IRegulatedBondToken
     * @notice Swap cash tokens for bond tokens
     * @dev This function:
     *      1. Transfers cashAmount of cash tokens from fromAddress to issuerAddress
     *      2. Mints bondAmount of bond tokens to toAddress
     *      cashAmount and bondAmount are independent (no decimal normalization or 1:1 requirement).
     *      Protected by SWAP_PERMISSION and nonReentrant modifier.
     */

    function swap(
        address cashTokenAddress,
        uint256 cashAmount,
        uint256 bondAmount,
        address fromAddress,
        address issuerAddress,
        address toAddress,
        string[] calldata metadataKeys,
        string[] calldata metadataValues
    ) external override requirePermission(PERMISSION_SWAP) nonReentrant {
        if (cashTokenAddress == address(0)) revert InvalidAddress(cashTokenAddress);
        if (fromAddress == address(0)) revert InvalidAddress(fromAddress);
        if (issuerAddress == address(0)) revert InvalidAddress(issuerAddress);
        if (toAddress == address(0)) revert InvalidAddress(toAddress);
        if (cashAmount == 0) revert InvalidAmount(cashAmount);
        if (bondAmount == 0) revert InvalidAmount(bondAmount);
        if (metadataKeys.length != metadataValues.length) revert InvalidMetadata();
        if (metadataKeys.length > MAX_METADATA_SIZE) revert MetadataTooLarge(metadataKeys.length, MAX_METADATA_SIZE);

        // All addresses involved in swap must be whitelisted for regulatory compliance
        if (whitelistEnabled && address(whitelistRegistry) != address(0)) {
            if (!whitelistRegistry.isWhitelisted(fromAddress)) {
                revert AccountNotWhitelisted(fromAddress);
            }
            if (!whitelistRegistry.isWhitelisted(issuerAddress)) {
                revert AccountNotWhitelisted(issuerAddress);
            }
            if (!whitelistRegistry.isWhitelisted(toAddress)) {
                revert AccountNotWhitelisted(toAddress);
            }
        }

        // Transfer cash tokens from fromAddress to issuerAddress (using SafeERC20 for non-standard tokens like USDT)
        IERC20Upgradeable(cashTokenAddress).safeTransferFrom(fromAddress, issuerAddress, cashAmount);

        // Mint bond tokens to toAddress
        _mint(toAddress, bondAmount);

        emit SwapExecuted(
            cashTokenAddress,
            address(this),
            cashAmount,
            bondAmount,
            fromAddress,
            issuerAddress,
            toAddress,
            metadataKeys,
            metadataValues,
            block.timestamp
        );
    }

    /**
     * @inheritdoc IRegulatedBondToken
     */
    function pause() external override requirePermission(PERMISSION_PAUSE) {
        _pause();
    }

    /**
     * @inheritdoc IRegulatedBondToken
     */
    function unpause() external override requirePermission(PERMISSION_UNPAUSE) {
        _unpause();
    }

    // ============ Metadata Functions ============

    /**
     * @notice Set bond metadata
     * @param key Metadata key
     * @param value Metadata value
     */
    function setMetadata(string calldata key, string calldata value) external requirePermission(PERMISSION_SET_METADATA) {
        _metadata[key] = value;
        emit MetadataUpdated(key, value, block.timestamp);
    }

    /**
     * @inheritdoc IRegulatedBondToken
     */
    function getMetadata(string calldata key) external view override returns (string memory) {
        return _metadata[key];
    }

    // ============ Configuration Functions ============

    /**
     * @notice Set whitelist registry
     * @param registry_ New whitelist registry address
     */
    function setWhitelistRegistry(address registry_) external requirePermission(PERMISSION_SET_WHITELIST_REGISTRY) {
        if (registry_ == address(0)) revert InvalidAddress(registry_);
        whitelistRegistry = IWhitelistRegistry(registry_);
    }

    /**
     * @notice Enable or disable whitelist enforcement
     * @param enabled Whether to enforce whitelist
     */
    function setWhitelistEnabled(bool enabled) external requirePermission(PERMISSION_TOGGLE_WHITELIST) {
        whitelistEnabled = enabled;
    }

    // ============ View Functions ============

    /**
     * @inheritdoc IRegulatedBondToken
     */
    function isFrozen(address account) external view override returns (bool) {
        return _frozenAccounts[account];
    }

    /**
     * @inheritdoc IRegulatedBondToken
     */
    function isWhitelisted(address account) external view override returns (bool) {
        if (!whitelistEnabled || address(whitelistRegistry) == address(0)) {
            return true;
        }
        return whitelistRegistry.isWhitelisted(account);
    }

    /**
     * @inheritdoc IRegulatedBondToken
     */
    function issuer() external view override returns (address) {
        return _issuer;
    }

    /**
     * @inheritdoc IRegulatedBondToken
     */
    function maxSupply() external view override returns (uint256) {
        return _maxSupply;
    }

    /**
     * @inheritdoc IRegulatedBondToken
     */
    function totalRedeemed() external view override returns (uint256) {
        return _totalRedeemed;
    }

    /**
     * @notice Get current transfer counter value
     * @return Current counter value
     */
    function transferCounter() external view returns (uint256) {
        return _transferCounter;
    }

    // ============ Internal Functions ============

    /**
     * @dev Hook that is called before any token transfer (including minting and burning)
     *      Forced transfers (by regulators) bypass whitelist and compliance checks
     *      but still respect pause status and frozen accounts
     */
    function _beforeTokenTransfer(address from, address to, uint256 value) internal override whenNotPaused {
        // Check frozen accounts (always enforced, even for forced transfers)
        if (from != address(0) && _frozenAccounts[from]) {
            revert AccountFrozen(from);
        }
        if (to != address(0) && _frozenAccounts[to]) {
            revert AccountFrozen(to);
        }
        // Check max supply on minting
        if (from == address(0) && _maxSupply > 0) {
            uint256 newTotalSupply = totalSupply() + value;
            if (newTotalSupply > _maxSupply) {
                revert MaxSupplyExceeded(newTotalSupply, _maxSupply);
            }
        }

        // Skip compliance checks for forced transfers, minting, and burning
        if (!_isForceTransfer && from != address(0) && to != address(0)) {
            // Check whitelist
            if (whitelistEnabled && address(whitelistRegistry) != address(0)) {
                if (!whitelistRegistry.isWhitelisted(from)) {
                    revert AccountNotWhitelisted(from);
                }
                if (!whitelistRegistry.isWhitelisted(to)) {
                    revert AccountNotWhitelisted(to);
                }
            }
        }

        super._beforeTokenTransfer(from, to, value);
    }

    /**
     * @dev Returns the number of decimals used for token amounts
     * @return Number of decimals (0-18)
     */
    function decimals() public view override returns (uint8) {
        return _decimals;
    }

    /**
     * @dev Override transfer to add reentrancy protection
     * @notice Protected against reentrancy attacks via external whitelist/compliance contracts
     */
    function transfer(address to, uint256 amount) public virtual override(ERC20Upgradeable, IERC20Upgradeable) nonReentrant returns (bool) {
        return super.transfer(to, amount);
    }

    /**
     * @dev Override transferFrom to add reentrancy protection
     * @notice Protected against reentrancy attacks via external whitelist/compliance contracts
     */
    function transferFrom(address from, address to, uint256 amount) public virtual override(ERC20Upgradeable, IERC20Upgradeable) nonReentrant returns (bool) {
        return super.transferFrom(from, to, amount);
    }
}
