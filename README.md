# @taas/contracts — Regulated Bond Tokenization

A Foundry-based smart contract system for regulated bond tokenization. Provides full bond lifecycle management — from creation, issuance, distribution, and trading to redemption — with built-in role-based access control (RBAC) and KYC/AML whitelisting.

## Architecture Overview

```
┌────────────────────────────────────────────────────┐
│                  Governance Layer                   │
│         ProxyAdmin  ·  TimelockController           │
│        (manages all upgradeable contract proxies)   │
└────────────────────┬───────────────────────────────┘
                     │ upgrade
┌────────────────────▼───────────────────────────────┐
│               Infrastructure Layer                  │
│                                                     │
│  ┌──────────────────┐    ┌──────────────────────┐  │
│  │   RoleRegistry   │    │  WhitelistRegistry   │  │
│  │ (global RBAC hub)│◄───│ (shared KYC list)    │  │
│  └──────────────────┘    └──────────────────────┘  │
└────────────────────┬───────────────────────────────┘
                     │ hasPermission / isWhitelisted
┌────────────────────▼───────────────────────────────┐
│                Application Layer                    │
│                                                     │
│  ┌──────────────────┐    ┌──────────────────────┐  │
│  │   BondFactory    │───►│ RegulatedBondToken   │  │
│  │  (bond factory)  │    │ (ERC-20 bond token)  │  │
│  │                  │    │ × N (one proxy each)  │  │
│  └──────────────────┘    └──────────────────────┘  │
└────────────────────────────────────────────────────┘
```

## Contracts

### Permissions (Library)

`src/libraries/Permissions.sol`

Single source of truth for all permission identifiers. Defines **20 permissions** across five categories:

| Category | Permissions | Count |
|----------|-------------|-------|
| Bond Lifecycle | `MINT` · `DISTRIBUTE` · `REDEEM` · `BATCH_REDEEM` · `BURN` · `SWAP` | 6 |
| Regulatory | `FREEZE` · `UNFREEZE` · `FORCE_TRANSFER` · `PAUSE` · `UNPAUSE` | 5 |
| Whitelist Management | `ADD_TO_WHITELIST` · `REMOVE_FROM_WHITELIST` · `BATCH_ADD_WHITELIST` · `BATCH_REMOVE_WHITELIST` | 4 |
| Configuration | `SET_METADATA` · `SET_WHITELIST_REGISTRY` · `TOGGLE_WHITELIST` | 3 |
| Factory / Platform | `CREATE_BOND` · `SET_FACTORY_IMPLEMENTATION` | 2 |

### RoleRegistry

`src/core/RoleRegistry.sol` — Upgradeable (Transparent Proxy)

Centralized, global permission management hub. Admins create **custom roles**, each bound to a set of permissions, and assign them to operator addresses. All other contracts authorize operations via `hasPermission(account, permission)`.

- Role assignments are **global** — they apply across all bonds, not per-bond
- Supports role creation, update, activation/deactivation
- Supports single and batch role assignment/revocation
- Emergency pause/unpause capability

### WhitelistRegistry

`src/core/WhitelistRegistry.sol` — Upgradeable (Transparent Proxy)

Shared KYC/AML whitelist used by all bond tokens on the platform.

- Supports single and batch (up to 100) address add/remove
- Whitelist operations are themselves permission-gated via RoleRegistry
- Bond tokens check the whitelist on transfer (toggleable per bond)

### RegulatedBondToken

`src/core/RegulatedBondToken.sol` — Upgradeable (Transparent Proxy)

Each bond is deployed as an independent proxy contract instance. Implements the ERC-20 standard and the ERC-7943 interface, providing full bond lifecycle management.

#### Lifecycle Operations

| Operation | Function | Description |
|-----------|----------|-------------|
| Mint | `mint(to, amount)` | Mint bond tokens to a target address, capped by `maxSupply` |
| Distribute | `distribute(recipients[], amounts[])` | Batch distribute from issuer to investors |
| Swap | `swap(cashToken, from, to, cashAmount, bondAmount)` | Investor exchanges cash tokens for bond tokens |
| Redeem | `redeem(holder, amount)` | Redeem at maturity — burns the holder's bond tokens |
| Batch Redeem | `batchRedeem(holders[], amounts[])` | Bulk redemption |
| Burn | `burn(from, amount)` | Destroy tokens from a specified address |

#### Regulatory Operations

| Operation | Function | Description |
|-----------|----------|-------------|
| Freeze | `freeze(account)` | Freeze an account — blocks all transfers |
| Unfreeze | `unfreeze(account)` | Remove freeze |
| Force Transfer | `forceTransfer(from, to, amount)` | Regulator-mandated transfer, bypasses whitelist |
| Sub-Transfer | `subTransfer(to, amount, metadata)` | Transfer with audit metadata |
| Pause / Unpause | `pause()` / `unpause()` | Halt or resume all transfers |

#### Transfer Rules (`_beforeTokenTransfer`)

1. All transfers blocked while contract is paused
2. Frozen accounts cannot send or receive
3. Minting enforces `maxSupply` cap
4. Standard transfers require whitelist check (when enabled)
5. Force transfers (`forceTransfer`) bypass the whitelist

#### Metadata

Each bond supports arbitrary key-value metadata (e.g. ISIN, maturity date). Metadata is initialized at creation time and can be updated via `setMetadata(key, value)`. All changes emit a `MetadataUpdated` event.

### BondFactory

`src/core/BondFactory.sol` — Non-upgradeable

Deploys new bond token proxy instances. When `createBond()` is called:

1. Verifies the caller has `CREATE_BOND` permission
2. Computes a unique Bond ID: `keccak256(name, symbol, issuer, maxSupply, businessId)`
3. Deploys a `TransparentUpgradeableProxy` pointing to the `RegulatedBondToken` implementation
4. Initializes bond parameters (name, symbol, decimals, issuer, whitelist, metadata, etc.)
5. Registers the bond in internal indexes and emits a `BondCreated` event

**Key design decision**: The factory does not grant any permissions automatically. All operational permissions must be configured separately via RoleRegistry after bond creation.

## Business Flow

```
1. Platform Setup
   ├── Deploy RoleRegistry + WhitelistRegistry + BondFactory
   ├── Create roles (Issuer, Operator, Compliance, Whitelist Manager, etc.)
   └── Assign roles to operational wallets

2. Bond Creation
   ├── Issuer calls BondFactory.createBond()
   ├── New TransparentUpgradeableProxy deployed
   └── Bond parameters and metadata initialized

3. Investor Onboarding
   └── Whitelist manager adds investor addresses to WhitelistRegistry

4. Issuance & Distribution
   ├── mint() — Mint bond tokens
   ├── distribute() — Distribute to investors
   └── swap() — Investors exchange cash tokens for bond tokens

5. Secondary Market Trading
   ├── Standard ERC-20 transfer/transferFrom (whitelist-enforced)
   └── subTransfer() — Transfer with audit metadata

6. Regulatory Intervention (as needed)
   ├── freeze/unfreeze — Freeze/unfreeze specific accounts
   ├── forceTransfer — Force transfer assets
   └── pause/unpause — Halt/resume all trading

7. Maturity & Redemption
   ├── redeem() — Single redemption
   ├── batchRedeem() — Bulk redemption
   └── burn() — Destroy tokens
```

## Project Structure

```
src/
├── core/
│   ├── BondFactory.sol              # Bond factory
│   ├── RegulatedBondToken.sol       # Regulated bond token (ERC-20 + ERC-7943)
│   ├── RoleRegistry.sol             # Role-based permission registry
│   └── WhitelistRegistry.sol        # KYC/AML whitelist registry
├── interfaces/
│   ├── IRegulatedBondToken.sol
│   ├── IRoleRegistry.sol
│   └── IWhitelistRegistry.sol
└── libraries/
    └── Permissions.sol              # Permission constant definitions

script/                              # Foundry deployment scripts
├── DeployWithProxy.s.sol            # Main deployment (full suite)
├── DeployBondTokenImplementation.s.sol
├── UpgradeContract.s.sol            # Contract upgrades
├── TransferProxyAdminOwnership.s.sol
├── TransferRoleRegistryAdmin.s.sol
├── TransferWhitelistRegistryAdmin.s.sol
└── CheckPermissionStatus.s.sol      # Permission audit

test/                                # Foundry tests
├── BondFactory.t.sol
├── RegulatedBondToken.t.sol
├── RoleRegistry.t.sol
├── SwapTest.t.sol
└── WhitelistRegistry.t.sol
```

## Tech Stack

- **Solidity** 0.8.21
- **Foundry** (forge / cast / anvil)
- **OpenZeppelin Contracts** (ERC-20, Access Control, Upgradeable, Pausable, ReentrancyGuard)
- **Transparent Proxy Pattern** for contract upgradeability
- **EVM Target**: London

## Getting Started

```bash
# Install dependencies
forge install

# Build
forge build

# Test
forge test

# Deploy (configure .env first)
cp .env.example .env
# Edit .env with PRIVATE_KEY, RPC_URL, CHAIN_ID
forge script script/DeployWithProxy.s.sol:DeployWithProxy --broadcast --rpc-url $RPC_URL
```

## Deployment Output

After deployment, the following contract addresses are generated and should be configured in the API service environment:

| Environment Variable | Contract |
|---------------------|----------|
| `PROXY_ADMIN` | ProxyAdmin (proxy management contract) |
| `ROLE_REGISTRY` | RoleRegistry proxy address |
| `WHITELIST_REGISTRY` | WhitelistRegistry proxy address |
| `BOND_FACTORY` | BondFactory address |
