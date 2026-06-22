// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import "@openzeppelin/contracts/proxy/transparent/TransparentUpgradeableProxy.sol";
import "@openzeppelin/contracts/proxy/transparent/ProxyAdmin.sol";
import "./RegulatedBondToken.sol";
import "../interfaces/IRoleRegistry.sol";
import "../libraries/Permissions.sol";

contract BondFactory {
    // Use permission constants from unified permission registry
    bytes32 public constant PERMISSION_CREATE_BOND = Permissions.PERMISSION_CREATE_BOND;
    bytes32 public constant PERMISSION_SET_FACTORY_IMPLEMENTATION = Permissions.PERMISSION_SET_FACTORY_IMPLEMENTATION;

    address public implementation;  // Changed from immutable to mutable
    ProxyAdmin public immutable proxyAdmin;
    
    // Unified permission registry
    IRoleRegistry public immutable roleRegistry;

    // ============ Custom Errors ============
    error InvalidAddress(address addr);
    error BondAlreadyExists(bytes32 bondId, address existingAddress);
    error InvalidImplementation(string reason);
    error Unauthorized(address caller, bytes32 permission);

    event BondCreated(
        address indexed proxy,
        address indexed issuer,
        string symbol,
        uint256 chainId,
        bytes32 bondId
    );
    
    event ImplementationUpdated(
        address indexed oldImplementation,
        address indexed newImplementation,
        address indexed updatedBy
    );

    mapping(bytes32 => address) public bondsById;
    mapping(address => address[]) public bondsByIssuer;
    address[] public allBonds;

    constructor(
        address implementation_, 
        address proxyAdmin_,
        address roleRegistry_
    ) {
        if (implementation_ == address(0)) revert InvalidAddress(implementation_);
        if (proxyAdmin_ == address(0)) revert InvalidAddress(proxyAdmin_);
        if (roleRegistry_ == address(0)) revert InvalidAddress(roleRegistry_);
        
        implementation = implementation_;
        proxyAdmin = ProxyAdmin(proxyAdmin_);
        roleRegistry = IRoleRegistry(roleRegistry_);
    }

    /**
     * @notice Check if an address has permission to create bond via RoleRegistry
     */
    function hasCreateBondPermission(address issuer_) external view returns (bool) {
        return roleRegistry.hasPermission(issuer_, PERMISSION_CREATE_BOND);
    }

    // ============ Implementation Management ============

    /**
     * @notice Update the bond token implementation address
     * @dev Only accounts with PERMISSION_SET_FACTORY_IMPLEMENTATION can update
     *      New bonds created after this will use the new implementation
     *      Existing bonds are NOT automatically affected (must be upgraded via ProxyAdmin)
     * @param newImplementation New RegulatedBondToken implementation address
     */
    function setImplementation(address newImplementation) external {
        // Unified permission: validate via RoleRegistry
        if (!roleRegistry.hasPermission(msg.sender, PERMISSION_SET_FACTORY_IMPLEMENTATION)) {
            revert Unauthorized(msg.sender, PERMISSION_SET_FACTORY_IMPLEMENTATION);
        }
        if (newImplementation == address(0)) {
            revert InvalidAddress(newImplementation);
        }
        
        // Verify it's a contract
        if (newImplementation.code.length == 0) {
            revert InvalidImplementation("Not a contract");
        }
        
        address oldImplementation = implementation;
        implementation = newImplementation;
        
        emit ImplementationUpdated(oldImplementation, newImplementation, msg.sender);
    }

    // ============ Bond ID Computation ============
    function _computeBondId(
        string memory name_,
        string memory symbol_,
        address issuer_,
        uint256 maxSupply_,
        bytes32 salt
    ) internal pure returns (bytes32) {
        return keccak256(abi.encode(name_, symbol_, issuer_, maxSupply_, salt));
    }

    /**
     * @notice Create a new bond token
     * @dev Only addresses with unified RoleRegistry permission can call this function
     *      All bonds created by this factory will use the factory's roleRegistry
     * @param name_ Bond name
     * @param symbol_ Bond symbol
     * @param decimals_ Token decimals
     * @param maxSupply_ Maximum supply (0 for unlimited)
     * @param whitelistRegistry_ Whitelist registry address
     * @param whitelistEnabled_ Whether whitelist is enabled
     * @param metadataKeys_ Metadata keys
     * @param metadataValues_ Metadata values
     * @param businessId Business identifier for bond ID generation
     * @return proxyAddr Address of created bond proxy
     * @return bondId Unique bond identifier
     */
    function createBond(
        string memory name_,
        string memory symbol_,
        uint8 decimals_,
        uint256 maxSupply_,
        address whitelistRegistry_,
        bool whitelistEnabled_,
        string[] memory metadataKeys_,
        string[] memory metadataValues_,
        bytes32 businessId
    ) external returns (address proxyAddr, bytes32 bondId) {
        // Unified permission: validate via RoleRegistry
        if (!roleRegistry.hasPermission(msg.sender, PERMISSION_CREATE_BOND)) {
            revert Unauthorized(msg.sender, PERMISSION_CREATE_BOND);
        }
        // The issuer is msg.sender
        address issuer_ = msg.sender;

        bondId = _computeBondId(name_, symbol_, issuer_, maxSupply_, businessId);
        address existingBond = bondsById[bondId];
        if (existingBond != address(0)) {
            revert BondAlreadyExists(bondId, existingBond);
        }

        bytes memory initData = abi.encodeWithSelector(
            RegulatedBondToken.initialize.selector,
            name_,
            symbol_,
            decimals_,
            issuer_,
            maxSupply_,
            whitelistRegistry_,
            whitelistEnabled_,
            address(roleRegistry),
            metadataKeys_,
            metadataValues_
        );
        TransparentUpgradeableProxy proxy =
            new TransparentUpgradeableProxy(implementation, address(proxyAdmin), initData);
        proxyAddr = address(proxy);

        bondsById[bondId] = proxyAddr;
        bondsByIssuer[issuer_].push(proxyAddr);
        allBonds.push(proxyAddr);

        emit BondCreated(proxyAddr, issuer_, symbol_, block.chainid, bondId);
    }

    function getBond(bytes32 bondId) external view returns (address) {
        return bondsById[bondId];
    }

    function getBondsByIssuer(address issuer_) external view returns (address[] memory) {
        return bondsByIssuer[issuer_];
    }

    function getAllBonds(uint256 offset, uint256 limit) external view returns (address[] memory page) {
        uint256 total = allBonds.length;
        if (offset >= total) return new address[](0);
        uint256 end = offset + limit;
        if (end > total) end = total;
        uint256 size = end - offset;
        page = new address[](size);
        for (uint256 i = 0; i < size; i++) {
            page[i] = allBonds[offset + i];
        }
    }
}
