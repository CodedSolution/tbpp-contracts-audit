// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import "@openzeppelin/contracts-upgradeable/token/ERC20/IERC20Upgradeable.sol";

/**
 * @title IRegulatedBondToken
 * @notice Interface for ERC-7943 compliant regulated bond tokens
 * @dev Extends ERC20 with bond-specific lifecycle management and regulatory controls
 */
interface IRegulatedBondToken is IERC20Upgradeable {
    // ============ Events ============

    /// @notice Emitted when bonds are minted
    event BondMinted(address indexed to, uint256 amount, string[] metadataKeys, string[] metadataValues, uint256 timestamp);

    /// @notice Emitted when bonds are distributed to investors
    event BondDistributed(address indexed from, address[] recipients, uint256[] amounts, string[] metadataKeys, string[] metadataValues, uint256 totalAmount);
    /// @notice Emitted when bonds are redeemed
    event BondRedeemed(address indexed holder, uint256 amount, string[] metadataKeys, string[] metadataValues, uint256 timestamp);

    /// @notice Emitted when bonds are redeemed in batch
    event BatchRedeemed(uint256 holderCount, uint256 totalAmount, address indexed executor, uint256 timestamp);

    /// @notice Emitted when bonds are burned
    event BondBurned(address indexed holder, uint256 amount, string[] metadataKeys, string[] metadataValues, uint256 timestamp);
    /// @notice Emitted when a forced transfer is executed
    /// @param from Source address
    /// @param to Destination address
    /// @param amount Transfer amount
    /// @param executor Address that executed the transfer
    /// @param reason Reason for the forced transfer
    /// @param metadataKeys Metadata keys for additional information
    /// @param metadataValues Metadata values for additional information
    /// @param transferId Unique transfer counter for this transfer
    event ForcedTransfer(
        address indexed from,
        address indexed to,
        uint256 amount,
        address indexed executor,
        string reason,
        string[] metadataKeys,
        string[] metadataValues,
        uint256 transferId
    );

    /// @notice Emitted when a swap operation is executed
    event SwapExecuted(
        address indexed cashToken,
        address indexed bondToken,
        uint256 cashAmount,
        uint256 bondAmount,
        address indexed fromAddress,
        address issuerAddress,
        address toAddress,
        string[] metadataKeys,
        string[] metadataValues,
        uint256 timestamp
    );

    /// @notice Emitted when a transfer is recorded with business timestamp
    event TransferRecorded(address indexed from, address indexed to, uint256 amount, uint256 businessTimestamp);

    /// @notice Emitted when a sub-transfer is executed with metadata
    /// @param from Source address
    /// @param to Destination address
    /// @param amount Transfer amount
    /// @param metadataKeys Metadata keys for additional information
    /// @param metadataValues Metadata values for additional information
    event SubTransfer(
        address indexed from,
        address indexed to,
        uint256 amount,
        string[] metadataKeys,
        string[] metadataValues
    );
    /// @notice Emitted when an account is frozen
    event AccountFrozenEvent(address indexed account, address indexed executor, string reason);

    /// @notice Emitted when an account is unfrozen
    event AccountUnfrozenEvent(address indexed account, address indexed executor);
    /// @notice Emitted when bond metadata is updated (flexible key-value)
    /// @dev KHA-30: Removed `indexed` from `key` parameter to preserve original string value in logs
    ///      (indexed dynamic types like string are stored as keccak256 hash, losing original data)
    event MetadataUpdated(string key, string value, uint256 timestamp);

    // ============ Errors ============

    error UnauthorizedAccess(address caller, bytes32 requiredRole);
    error AccountFrozen(address account);
    error AccountNotWhitelisted(address account);
    error TransferNotAllowed(address from, address to, uint256 amount);
    error InvalidAmount(uint256 amount);
    error InvalidAddress(address addr);
    error ArrayLengthMismatch(uint256 holdersLength, uint256 amountsLength);
    error MaxSupplyExceeded(uint256 requested, uint256 maxSupply);
    error SwapFailed(string reason);
    error InvalidBusinessTimestamp(uint256 businessTimestamp, uint256 blockTimestamp);
    error BatchSizeTooLarge(uint256 provided, uint256 maximum);
    error DuplicateAddress(address addr);
    error InvalidMetadata();
    error MetadataTooLarge(uint256 provided, uint256 maximum);

    // ============ Bond Lifecycle Functions ============

    /**
     * @notice Mint bonds to a specified address
     * @param to Address to mint bonds to
     * @param amount Amount of bonds to mint
     * @param metadataKeys Keys for metadata
     * @param metadataValues Values for metadata
     */
    function mint(address to, uint256 amount, string[] calldata metadataKeys, string[] calldata metadataValues) external;

    /**
     * @notice Distribute bonds to multiple recipients
     * @param recipients Array of recipient addresses
     * @param amounts Array of amounts for each recipient
     * @param metadataKeys Keys for metadata
     * @param metadataValues Values for metadata
     */
    function distribute(address[] calldata recipients, uint256[] calldata amounts, string[] calldata metadataKeys, string[] calldata metadataValues) external;
    /**
     * @notice Redeem bonds from holder
     * @param holder Address of the bond holder
     * @param amount Amount to redeem
     * @param metadataKeys Keys for metadata
     * @param metadataValues Values for metadata
     */
    function redeem(address holder, uint256 amount, string[] calldata metadataKeys, string[] calldata metadataValues) external;

    /**
     * @notice Redeem bonds from multiple holders in a single transaction
     * @dev Provides gas optimization for large-scale redemptions
     * @param holders Array of bond holder addresses
     * @param amounts Array of amounts to redeem for each holder
     */
    function batchRedeem(address[] calldata holders, uint256[] calldata amounts) external;

    /**
     * @notice Burn bonds from an address
     * @param from Address to burn from
     * @param amount Amount to burn
     * @param metadataKeys Keys for metadata
     * @param metadataValues Values for metadata
     */
    function burn(address from, uint256 amount, string[] calldata metadataKeys, string[] calldata metadataValues) external;

    // ============ Regulatory Functions ============

    /**
     * @notice Freeze an account, preventing all transfers
     * @param account Address to freeze
     * @param reason Reason for freezing
     */
    function freeze(address account, string calldata reason) external;

    /**
     * @notice Unfreeze an account
     * @param account Address to unfreeze
     */
    function unfreeze(address account) external;

    /**
     * @notice Transfer tokens with metadata
     * @dev Similar to standard ERC20 transfer but with additional metadata support
     * @param to Destination address
     * @param amount Amount to transfer
     * @param metadataKeys Keys for metadata
     * @param metadataValues Values for metadata
     * @return True if transfer succeeded
     */
    function subTransfer(address to, uint256 amount, string[] calldata metadataKeys, string[] calldata metadataValues) external returns (bool);

    /**
     * @notice Force transfer tokens between accounts (regulatory action)
     * @param from Source address
     * @param to Destination address
     * @param amount Amount to transfer
     * @param reason Reason for forced transfer
     * @param metadataKeys Keys for metadata
     * @param metadataValues Values for metadata
     */
    function forceTransfer(address from, address to, uint256 amount, string calldata reason, string[] calldata metadataKeys, string[] calldata metadataValues)
        external;

    /**
     * @notice Swap cash tokens for bond tokens
     * @param cashTokenAddress Address of the cash token (ERC20)
     * @param cashAmount Amount of cash tokens to transfer from fromAddress to issuerAddress
     * @param bondAmount Amount of bond tokens to mint to toAddress
     * @param fromAddress Address to deduct cash tokens from
     * @param issuerAddress Address to send cash tokens to (issuer)
     * @param toAddress Address to mint bond tokens to
     * @param metadataKeys Optional metadata keys to attach to the swap event
     * @param metadataValues Optional metadata values to attach to the swap event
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
    ) external;

    /**
     * @notice Pause all token transfers
     */
    function pause() external;
    /**
     * @notice Unpause token transfers
     */
    function unpause() external;

    // ============ Whitelist Management Functions ============

    // ============ View Functions ============

    /**
     * @notice Check if an account is frozen
     * @param account Address to check
     * @return True if frozen
     */
    function isFrozen(address account) external view returns (bool);

    /**
     * @notice Check if an account is whitelisted
     * @param account Address to check
     * @return True if whitelisted
     */
    function isWhitelisted(address account) external view returns (bool);

    /**
     * @notice Get bond metadata
     * @param key Metadata key
     * @return Metadata value
     */
    function getMetadata(string calldata key) external view returns (string memory);

    /**
     * @notice Get bond issuer address
     * @return Address of the issuer
     */
    function issuer() external view returns (address);
    /**
     * @notice Get maximum supply
     * @return Maximum supply (0 = infinite)
     */
    function maxSupply() external view returns (uint256);
    /**
     * @notice Get total amount redeemed
     * @return Total redeemed amount
     */
    function totalRedeemed() external view returns (uint256);

    // ============ Bond Metadata Functions ============

    /**
     * @notice Set bond metadata
     * @param key Metadata key
     * @param value Metadata value
     */
    function setMetadata(string calldata key, string calldata value) external;
}
