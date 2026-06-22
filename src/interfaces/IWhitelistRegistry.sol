// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

/**
 * @title IWhitelistRegistry
 * @notice Interface for managing KYC/AML whitelisted addresses
 */
interface IWhitelistRegistry {
    // ============ Events ============

    event AddressWhitelisted(address indexed account, address indexed operator, uint256 timestamp);

    event AddressRemovedFromWhitelist(address indexed account, address indexed operator, uint256 timestamp);
    event BatchWhitelisted(address[] accounts, address indexed operator, uint256 timestamp);

    // ============ Errors ============

    error AlreadyWhitelisted(address account);
    error NotWhitelisted(address account);
    error InvalidAddress(address account);
    error EmptyArray();
    error BatchSizeTooLarge(uint256 provided, uint256 maximum);

    // ============ Functions ============

    /**
     * @notice Add an address to the whitelist
     * @param account Address to whitelist
     */
    function addToWhitelist(address account) external;

    /**
     * @notice Remove an address from the whitelist
     * @param account Address to remove
     */
    function removeFromWhitelist(address account) external;

    /**
     * @notice Add multiple addresses to the whitelist
     * @param accounts Array of addresses to whitelist
     */
    function batchAddToWhitelist(address[] calldata accounts) external;

    /**
     * @notice Remove multiple addresses from the whitelist
     * @param accounts Array of addresses to remove
     */
    function batchRemoveFromWhitelist(address[] calldata accounts) external;

    /**
     * @notice Check if an address is whitelisted
     * @param account Address to check
     * @return True if whitelisted
     */
    function isWhitelisted(address account) external view returns (bool);

    /**
     * @notice Get all whitelisted addresses
     * @return Array of whitelisted addresses
     */
    function getWhitelistedAddresses() external view returns (address[] memory);

    /**
     * @notice Get the total count of whitelisted addresses
     * @return Count of whitelisted addresses
     */
    function whitelistCount() external view returns (uint256);
}
