// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Driftbound Labs LLC (https://paxiom.org)
pragma solidity ^0.8.24;

interface IEIP3009USDC {
    function receiveWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external;

    function transfer(address to, uint256 value) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

/**
 * @title PaxiomAtomicClearingSplit
 * @notice Non-custodial, zero-balance atomic EIP-3009 settlement & basis-point verification fee router for Base USDC.
 * @dev Regulatory & Security Invariants:
 *   1. ZERO CUSTODY / ZERO FLOAT: Pulls exact `grossAmount` via Circle EIP-3009 `receiveWithAuthorization`
 *      (`to == address(this)` signed explicitly by `payer`) and atomically distributes `(grossAmount - fee)`
 *      to `sellerPayTo` and `fee` to `paxiomFeeTreasury` in the exact same EVM transaction.
 *   2. HARD IMMUTABLE FEE CAP: `feeBps` is immutable at deployment and strictly capped at `<= 50 bps` (`0.50%`),
 *      with zero admin keys, zero upgradeability, and zero pause/seize functions.
 *   3. POST-CALL ZERO-BALANCE ASSERTION: Reverts unless `usdc.balanceOf(address(this)) == preBal` so funds
 *      can never rest in the contract across blocks.
 */
contract PaxiomAtomicClearingSplit {
    IEIP3009USDC public immutable usdc;
    address public immutable paxiomFeeTreasury;
    uint16 public immutable feeBps;
    uint16 public constant MAX_FEE_BPS = 50; // 0.50% hard ceiling

    error InvalidAddress();
    error FeeTooHigh(uint16 requestedBps, uint16 maxBps);
    error ZeroAmount();
    error SellerTransferFailed();
    error FeeTransferFailed();
    error ResidualBalanceViolation();

    event PaxiomAtomicSettlement(
        address indexed payer,
        address indexed sellerPayTo,
        bytes32 indexed nonce,
        uint256 grossAmount,
        uint256 sellerNetAmount,
        uint256 paxiomFeeAmount,
        bytes32 expectedSchemaHash
    );

    constructor(address _usdc, address _paxiomFeeTreasury, uint16 _feeBps) {
        if (_usdc == address(0) || _paxiomFeeTreasury == address(0)) revert InvalidAddress();
        if (_feeBps > MAX_FEE_BPS) revert FeeTooHigh(_feeBps, MAX_FEE_BPS);
        usdc = IEIP3009USDC(_usdc);
        paxiomFeeTreasury = _paxiomFeeTreasury;
        feeBps = _feeBps;
    }

    /**
     * @notice Deterministically binds `sellerPayTo`, `expectedSchemaHash`, and caller `salt` into the EIP-3009 nonce
     *         so no observer/relayer can substitute `sellerPayTo` without invalidating the payer's signature.
     */
    function computeBoundNonce(
        address sellerPayTo,
        bytes32 expectedSchemaHash,
        bytes32 salt
    ) public pure returns (bytes32) {
        return keccak256(abi.encode(sellerPayTo, expectedSchemaHash, salt));
    }

    /**
     * @notice Atomically settles an EIP-3009 buyer authorization and splits net proceeds + verification bps.
     * @dev The payer MUST sign `nonce = computeBoundNonce(sellerPayTo, expectedSchemaHash, salt)` so that
     *      `sellerPayTo` and `expectedSchemaHash` are cryptographically committed inside the EIP-3009 signature.
     */
    function settleAndSplitWithAuthorization(
        address payer,
        address sellerPayTo,
        uint256 grossAmount,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 salt,
        bytes32 expectedSchemaHash,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        if (sellerPayTo == address(0)) revert InvalidAddress();
        if (grossAmount == 0) revert ZeroAmount();

        // Cryptographically bind `sellerPayTo` and `expectedSchemaHash` into the EIP-3009 nonce
        bytes32 boundNonce = keccak256(abi.encode(sellerPayTo, expectedSchemaHash, salt));

        uint256 preBal = usdc.balanceOf(address(this));

        // 1. Pull exact EIP-3009 authorization signed by `payer` to `address(this)` with `boundNonce`
        usdc.receiveWithAuthorization(
            payer,
            address(this),
            grossAmount,
            validAfter,
            validBefore,
            boundNonce,
            v,
            r,
            s
        );

        // 2. Compute immutable basis-point verification fee (rounds down; 0 fee on sub-threshold micro-amounts)
        uint256 feeAmount = (grossAmount * uint256(feeBps)) / 10_000;
        uint256 sellerNet = grossAmount - feeAmount;

        // 3. Atomic same-tx payout to seller + Paxiom fee treasury
        if (!usdc.transfer(sellerPayTo, sellerNet)) revert SellerTransferFailed();
        if (feeAmount > 0) {
            if (!usdc.transfer(paxiomFeeTreasury, feeAmount)) revert FeeTransferFailed();
        }

        // 4. Enforce zero retained balance
        if (usdc.balanceOf(address(this)) != preBal) revert ResidualBalanceViolation();

        emit PaxiomAtomicSettlement(
            payer,
            sellerPayTo,
            boundNonce,
            grossAmount,
            sellerNet,
            feeAmount,
            expectedSchemaHash
        );
    }
}
