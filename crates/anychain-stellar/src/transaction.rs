use crate::address::StellarAddress;
use crate::format::StellarFormat;
use crate::StellarPublicKey;
use anychain_core::{
    crypto::sha256,
    transaction::{Transaction, TransactionError, TransactionId},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use core::fmt;
use std::str::FromStr;
use stellar_xdr::{
    AlphaNum12, AlphaNum4, Asset, AssetCode12, AssetCode4, BytesM, ChangeTrustAsset, ChangeTrustOp,
    ContractId, CreateAccountOp, DecoratedSignature, Hash, HostFunction, InvokeContractArgs,
    InvokeHostFunctionOp, Limits, Memo, Operation, OperationBody, PaymentOp, Preconditions,
    ReadXdr, ScAddress, ScSymbol, ScVal, SequenceNumber, Signature, SignatureHint,
    SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
    SorobanCredentials, StringM, Transaction as Tx, TransactionEnvelope, TransactionExt,
    TransactionSignaturePayload, TransactionSignaturePayloadTaggedTransaction,
    TransactionV1Envelope, VecM, WriteXdr,
};

const MAINNET_NETWORK_ID: &str = "Public Global Stellar Network ; September 2015";
const TESTNET_NETWORK_ID: &str = "Test SDF Network ; September 2015";

/// Maximum number of operations allowed in a single Stellar transaction (`VecM<Operation, 100>`).
pub const MAX_STELLAR_OPERATIONS: usize = 100;

fn network_passphrase(network_id: u8) -> Result<&'static str, TransactionError> {
    match network_id {
        0 => Ok(MAINNET_NETWORK_ID),
        1 => Ok(TESTNET_NETWORK_ID),
        _ => Err(TransactionError::Message(format!(
            "Invalid network ID: {}",
            network_id
        ))),
    }
}

fn network_id_from_hash(hash: &[u8; 32]) -> Result<u8, TransactionError> {
    if *hash == sha256(MAINNET_NETWORK_ID.as_bytes()) {
        Ok(0)
    } else if *hash == sha256(TESTNET_NETWORK_ID.as_bytes()) {
        Ok(1)
    } else {
        Err(TransactionError::Message(
            "Unsupported network ID in signature payload".to_string(),
        ))
    }
}

fn validate_asset_code(asset_code: &str) -> Result<(), TransactionError> {
    if asset_code.is_empty() || asset_code.len() > 12 {
        return Err(TransactionError::Message(format!(
            "Invalid asset code length: {}",
            asset_code.len()
        )));
    }
    if !asset_code.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(TransactionError::Message(format!(
            "Invalid asset code '{}': must contain only ASCII alphanumeric characters",
            asset_code
        )));
    }
    Ok(())
}

fn decode_asset_code_bytes(
    bytes: &[u8],
    min_len: usize,
    max_len: usize,
) -> Result<String, TransactionError> {
    let len = bytes
        .iter()
        .rposition(|&b| b != 0)
        .map(|idx| idx + 1)
        .unwrap_or(0);
    if len < min_len || len > max_len {
        return Err(TransactionError::Message(format!(
            "Invalid asset code length for variant: expected {}..={}, got {}",
            min_len, max_len, len
        )));
    }
    let raw = &bytes[..len];
    if !raw.iter().all(|b| b.is_ascii_alphanumeric()) {
        return Err(TransactionError::Message(
            "Invalid asset code: must contain only ASCII alphanumeric characters without embedded nulls"
                .to_string(),
        ));
    }
    String::from_utf8(raw.to_vec()).map_err(|e| TransactionError::Message(e.to_string()))
}

fn asset_code_4(asset_code: &str, issuer: &StellarAddress) -> Result<AlphaNum4, TransactionError> {
    validate_asset_code(asset_code)?;
    let code =
        AssetCode4::from_str(asset_code).map_err(|e| TransactionError::Message(e.to_string()))?;
    let issuer = issuer.to_account_id()?;
    Ok(AlphaNum4 {
        asset_code: code,
        issuer,
    })
}

fn asset_code_12(
    asset_code: &str,
    issuer: &StellarAddress,
) -> Result<AlphaNum12, TransactionError> {
    validate_asset_code(asset_code)?;
    let code =
        AssetCode12::from_str(asset_code).map_err(|e| TransactionError::Message(e.to_string()))?;
    let issuer = issuer.to_account_id()?;
    Ok(AlphaNum12 {
        asset_code: code,
        issuer,
    })
}

fn build_asset(asset_code: &str, issuer: &StellarAddress) -> Result<Asset, TransactionError> {
    validate_asset_code(asset_code)?;
    match asset_code.len() {
        1..=4 => Ok(Asset::CreditAlphanum4(asset_code_4(asset_code, issuer)?)),
        5..=12 => Ok(Asset::CreditAlphanum12(asset_code_12(asset_code, issuer)?)),
        _ => Err(TransactionError::Message(format!(
            "Invalid asset code length: {}",
            asset_code.len()
        ))),
    }
}

fn build_trust_line(
    asset_code: &str,
    issuer: &StellarAddress,
) -> Result<ChangeTrustAsset, TransactionError> {
    validate_asset_code(asset_code)?;
    match asset_code.len() {
        1..=4 => Ok(ChangeTrustAsset::CreditAlphanum4(asset_code_4(
            asset_code, issuer,
        )?)),
        5..=12 => Ok(ChangeTrustAsset::CreditAlphanum12(asset_code_12(
            asset_code, issuer,
        )?)),
        _ => Err(TransactionError::Message(format!(
            "Invalid asset code length: {}",
            asset_code.len()
        ))),
    }
}

fn scaddress_to_contract(addr: &ScAddress) -> Result<String, TransactionError> {
    if let ScAddress::Contract(contract) = addr {
        return Ok(contract.to_string());
    }
    Err(TransactionError::Message(
        "scval cannot convert to contract address".to_string(),
    ))
}

fn scval_to_address(val: &ScVal) -> Result<StellarAddress, TransactionError> {
    if let ScVal::Address(ScAddress::Account(account)) = val {
        return Ok(StellarAddress::from_account_id(account)?);
    }
    Err(TransactionError::Message(
        "scval cannot convert to stellar address".to_string(),
    ))
}

fn scval_to_amount(val: &ScVal) -> Result<i64, TransactionError> {
    if let ScVal::I64(amount) = val {
        return Ok(*amount);
    }
    Err(TransactionError::Message(
        "scval cannot convert to amount".to_string(),
    ))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum StellarMemo {
    None,
    Text(String),
    Id(u64),
}

impl StellarMemo {
    fn to_memo(&self) -> Result<Memo, TransactionError> {
        match self {
            StellarMemo::None => Ok(Memo::None),
            StellarMemo::Text(text) => {
                let memo = StringM::from_str(text)
                    .map_err(|e| TransactionError::Message(e.to_string()))?;
                Ok(Memo::Text(memo))
            }
            StellarMemo::Id(id) => Ok(Memo::Id(*id)),
        }
    }

    fn from_memo(memo: &Memo) -> Result<Self, TransactionError> {
        match memo {
            Memo::None => Ok(StellarMemo::None),
            Memo::Text(text) => Ok(StellarMemo::Text(text.to_string())),
            Memo::Id(id) => Ok(StellarMemo::Id(*id)),
            _ => Err(TransactionError::Message(
                "Unsupported memo type".to_string(),
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum StellarToken {
    Classic {
        asset_code: String,
        issuer: StellarAddress,
    },
    Soroban {
        contract: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StellarTrustLine {
    pub asset_code: String,
    pub issuer: StellarAddress,
    pub limit: i64,
}

impl StellarTrustLine {
    fn to_operation_body(&self) -> Result<OperationBody, TransactionError> {
        if self.limit < 0 {
            return Err(TransactionError::Message(format!(
                "ChangeTrust limit must be non-negative, got {}",
                self.limit
            )));
        }
        let trust_line = build_trust_line(&self.asset_code, &self.issuer)?;
        let trust_line = ChangeTrustOp {
            line: trust_line,
            limit: self.limit,
        };
        Ok(OperationBody::ChangeTrust(trust_line))
    }
}

/// Represents a single operation inside a Stellar transaction (`1..=100` operations per transaction).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum StellarOperation {
    /// Native XLM transfer: encodes as `Payment` (`Asset::Native`) when `has_account == true`,
    /// or `CreateAccount` when `has_account == false`.
    NativeTransfer {
        to: StellarAddress,
        amount: i64,
        has_account: bool,
    },
    /// Classic asset (`Payment`) or Soroban token (`InvokeHostFunction`) transfer.
    TokenTransfer {
        token: StellarToken,
        to: StellarAddress,
        amount: i64,
    },
    /// Trustline creation, update, or removal (`limit == 0`).
    ChangeTrust(StellarTrustLine),
}

impl StellarOperation {
    /// Native XLM `Payment` to an existing Stellar account (`has_account = true`).
    pub fn payment(to: StellarAddress, amount: i64) -> Self {
        Self::NativeTransfer {
            to,
            amount,
            has_account: true,
        }
    }

    /// Native XLM `CreateAccount` to fund a new Stellar account (`has_account = false`).
    pub fn create_account(to: StellarAddress, starting_balance: i64) -> Self {
        Self::NativeTransfer {
            to,
            amount: starting_balance,
            has_account: false,
        }
    }

    /// Native XLM transfer (`Payment` when `has_account == true`, `CreateAccount` when `false`).
    pub fn native_transfer(to: StellarAddress, amount: i64, has_account: bool) -> Self {
        Self::NativeTransfer {
            to,
            amount,
            has_account,
        }
    }

    /// Classic Stellar asset `Payment` (`CreditAlphanum4` or `CreditAlphanum12`).
    pub fn classic_payment(
        asset_code: impl Into<String>,
        issuer: StellarAddress,
        to: StellarAddress,
        amount: i64,
    ) -> Self {
        Self::TokenTransfer {
            token: StellarToken::Classic {
                asset_code: asset_code.into(),
                issuer,
            },
            to,
            amount,
        }
    }

    /// Token transfer using an explicit [`StellarToken`].
    pub fn token_transfer(token: StellarToken, to: StellarAddress, amount: i64) -> Self {
        Self::TokenTransfer { token, to, amount }
    }

    /// `ChangeTrust` operation to create, update, or remove (`limit == 0`) a trustline.
    pub fn change_trust(asset_code: impl Into<String>, issuer: StellarAddress, limit: i64) -> Self {
        Self::ChangeTrust(StellarTrustLine {
            asset_code: asset_code.into(),
            issuer,
            limit,
        })
    }

    fn is_soroban(&self) -> bool {
        matches!(
            self,
            Self::TokenTransfer {
                token: StellarToken::Soroban { .. },
                ..
            }
        )
    }

    fn to_operation_body(&self, from: &StellarAddress) -> Result<OperationBody, TransactionError> {
        match self {
            StellarOperation::ChangeTrust(trust_line) => trust_line.to_operation_body(),
            StellarOperation::NativeTransfer {
                to,
                amount,
                has_account,
            } => {
                if *amount <= 0 {
                    let op_name = if *has_account {
                        "Payment"
                    } else {
                        "CreateAccount"
                    };
                    return Err(TransactionError::Message(format!(
                        "{} amount must be positive, got {}",
                        op_name, amount
                    )));
                }
                if *has_account {
                    Ok(OperationBody::Payment(PaymentOp {
                        destination: to.to_muxed_account()?,
                        asset: Asset::Native,
                        amount: *amount,
                    }))
                } else {
                    Ok(OperationBody::CreateAccount(CreateAccountOp {
                        destination: to.to_account_id()?,
                        starting_balance: *amount,
                    }))
                }
            }
            StellarOperation::TokenTransfer { token, to, amount } => {
                if *amount <= 0 {
                    return Err(TransactionError::Message(format!(
                        "Token transfer amount must be positive, got {}",
                        amount
                    )));
                }
                match token {
                    StellarToken::Classic { asset_code, issuer } => {
                        Ok(OperationBody::Payment(PaymentOp {
                            destination: to.to_muxed_account()?,
                            asset: build_asset(asset_code, issuer)?,
                            amount: *amount,
                        }))
                    }
                    StellarToken::Soroban { contract } => {
                        let contract = ContractId::from_str(contract)
                            .map_err(|e| TransactionError::Message(e.to_string()))?;
                        let contract = ScAddress::Contract(contract);

                        let function = StringM::try_from("transfer")
                            .map_err(|e| TransactionError::Message(e.to_string()))?;
                        let function = ScSymbol(function);

                        let from = ScVal::Address(ScAddress::Account(from.to_account_id()?));
                        let to = ScVal::Address(ScAddress::Account(to.to_account_id()?));
                        let amount = ScVal::I64(*amount);

                        let args: VecM<ScVal> =
                            vec![from, to, amount].try_into().map_err(|_| {
                                TransactionError::Message("VecM transfer error".to_string())
                            })?;

                        let args = InvokeContractArgs {
                            contract_address: contract,
                            function_name: function,
                            args,
                        };

                        let host_function = HostFunction::InvokeContract(args.clone());

                        let credentials = SorobanCredentials::SourceAccount;
                        let root_invocation = SorobanAuthorizedInvocation {
                            function: SorobanAuthorizedFunction::ContractFn(args),
                            sub_invocations: vec![].try_into().map_err(|_| {
                                TransactionError::Message("VecM transfer error".to_string())
                            })?,
                        };
                        let auth = SorobanAuthorizationEntry {
                            credentials,
                            root_invocation,
                        };

                        let op = InvokeHostFunctionOp {
                            host_function,
                            auth: vec![auth].try_into().map_err(|_| {
                                TransactionError::Message("VecM transfer error".to_string())
                            })?,
                        };

                        Ok(OperationBody::InvokeHostFunction(op))
                    }
                }
            }
        }
    }

    fn from_operation_body(body: &OperationBody) -> Result<Self, TransactionError> {
        match body {
            OperationBody::Payment(PaymentOp {
                destination,
                amount,
                asset,
            }) => {
                if *amount <= 0 {
                    return Err(TransactionError::Message(format!(
                        "Payment amount must be positive, got {}",
                        amount
                    )));
                }
                let to = StellarAddress::from_muxed_account(destination)?;
                match asset {
                    Asset::Native => Ok(StellarOperation::NativeTransfer {
                        to,
                        amount: *amount,
                        has_account: true,
                    }),
                    Asset::CreditAlphanum4(AlphaNum4 { asset_code, issuer }) => {
                        let asset_code = decode_asset_code_bytes(&asset_code.0, 1, 4)?;
                        let issuer = StellarAddress::from_account_id(issuer)?;
                        Ok(StellarOperation::TokenTransfer {
                            token: StellarToken::Classic { asset_code, issuer },
                            to,
                            amount: *amount,
                        })
                    }
                    Asset::CreditAlphanum12(AlphaNum12 { asset_code, issuer }) => {
                        let asset_code = decode_asset_code_bytes(&asset_code.0, 5, 12)?;
                        let issuer = StellarAddress::from_account_id(issuer)?;
                        Ok(StellarOperation::TokenTransfer {
                            token: StellarToken::Classic { asset_code, issuer },
                            to,
                            amount: *amount,
                        })
                    }
                }
            }
            OperationBody::CreateAccount(CreateAccountOp {
                destination,
                starting_balance,
            }) => {
                if *starting_balance <= 0 {
                    return Err(TransactionError::Message(format!(
                        "CreateAccount amount must be positive, got {}",
                        starting_balance
                    )));
                }
                let to = StellarAddress::from_account_id(destination)?;
                Ok(StellarOperation::NativeTransfer {
                    to,
                    amount: *starting_balance,
                    has_account: false,
                })
            }
            OperationBody::InvokeHostFunction(op) => {
                if let HostFunction::InvokeContract(args) = &op.host_function {
                    if args.function_name.0.as_slice() != b"transfer".as_slice() {
                        return Err(TransactionError::Message(format!(
                            "Unsupported contract call function '{}': only 'transfer' is supported",
                            args.function_name.0
                        )));
                    }
                    if args.args.len() != 3 {
                        return Err(TransactionError::Message(format!(
                            "Invalid transfer call: expected 3 arguments, got {}",
                            args.args.len()
                        )));
                    }
                    let contract = scaddress_to_contract(&args.contract_address)?;
                    match (args.args.get(1), args.args.get(2)) {
                        (Some(to), Some(amount)) => {
                            let to = scval_to_address(to)?;
                            let amount = scval_to_amount(amount)?;
                            if amount <= 0 {
                                return Err(TransactionError::Message(format!(
                                    "Token transfer amount must be positive, got {}",
                                    amount
                                )));
                            }
                            Ok(StellarOperation::TokenTransfer {
                                token: StellarToken::Soroban { contract },
                                to,
                                amount,
                            })
                        }
                        _ => Err(TransactionError::Message(
                            "invalid contract call".to_string(),
                        )),
                    }
                } else {
                    Err(TransactionError::Message(
                        "invalid contract call".to_string(),
                    ))
                }
            }
            OperationBody::ChangeTrust(trust_line) => {
                if trust_line.limit < 0 {
                    return Err(TransactionError::Message(format!(
                        "ChangeTrust limit must be non-negative, got {}",
                        trust_line.limit
                    )));
                }
                match &trust_line.line {
                    ChangeTrustAsset::CreditAlphanum4(AlphaNum4 { asset_code, issuer }) => {
                        let asset_code = decode_asset_code_bytes(&asset_code.0, 1, 4)?;
                        let issuer = StellarAddress::from_account_id(issuer)?;
                        Ok(StellarOperation::ChangeTrust(StellarTrustLine {
                            asset_code,
                            issuer,
                            limit: trust_line.limit,
                        }))
                    }
                    ChangeTrustAsset::CreditAlphanum12(AlphaNum12 { asset_code, issuer }) => {
                        let asset_code = decode_asset_code_bytes(&asset_code.0, 5, 12)?;
                        let issuer = StellarAddress::from_account_id(issuer)?;
                        Ok(StellarOperation::ChangeTrust(StellarTrustLine {
                            asset_code,
                            issuer,
                            limit: trust_line.limit,
                        }))
                    }
                    _ => Err(TransactionError::Message(
                        "Unsupported trust asset type".to_string(),
                    )),
                }
            }
            _ => Err(TransactionError::Message(
                "Unsupported operation type".to_string(),
            )),
        }
    }
}

type LegacyFields = (
    Option<StellarTrustLine>,
    Option<StellarToken>,
    StellarAddress,
    bool,
    i64,
);

fn empty_legacy_fields() -> LegacyFields {
    (None, None, StellarAddress(String::new()), false, 0)
}

fn legacy_fields_from_operation(op: &StellarOperation) -> LegacyFields {
    match op {
        StellarOperation::NativeTransfer {
            to,
            amount,
            has_account,
        } => (None, None, to.clone(), *has_account, *amount),
        StellarOperation::TokenTransfer { token, to, amount } => {
            (None, Some(token.clone()), to.clone(), true, *amount)
        }
        StellarOperation::ChangeTrust(trust_line) => (
            Some(trust_line.clone()),
            None,
            trust_line.issuer.clone(),
            true,
            0,
        ),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StellarTransactionParameters {
    pub trust_line: Option<StellarTrustLine>,
    pub token: Option<StellarToken>,
    pub from: StellarAddress,
    pub to: StellarAddress,
    pub has_account: bool,
    pub amount: i64,
    /// Total transaction fee in stroops (Stellar `Tx.fee`, must be `> 0`; typically at least
    /// `base_fee * operations.len()`, e.g. `100 * operations.len()` on mainnet/testnet).
    pub fee: u32,
    /// Current source account sequence number prior to this transaction.
    /// Encoded on Stellar as `SequenceNumber(nonce + 1)` and decoded as `tx.seq_num - 1`.
    pub nonce: i64,
    pub memo: StellarMemo,
    /// `0` for Stellar Mainnet, `1` for Stellar Testnet.
    pub network_id: u8,
    /// Multi-operation list (`1..=100` operations).
    ///
    /// - `None`: legacy single-operation mode using `trust_line`, `token`, `to`, `has_account`,
    ///   and `amount`.
    /// - `Some(ops)`: explicit operation list (`1..=100` operations); legacy single-operation
    ///   fields are ignored on encode. Empty (`Some(vec![])`) and oversized (`> 100`) lists are
    ///   rejected with [`TransactionError`].
    ///
    /// When decoded via [`StellarTransaction::from_bytes`] / [`FromStr`], `operations` is always
    /// `Some(ops)` containing all decoded operations (`1..=100`). Legacy single-operation fields
    /// are populated when `ops.len() == 1` and left empty/default when `ops.len() > 1`.
    pub operations: Option<Vec<StellarOperation>>,
}

impl StellarTransactionParameters {
    /// Creates parameters for a single-operation Stellar transaction.
    ///
    /// Populates both `operations` (`Some(vec![operation])`) and the legacy single-operation
    /// fields (`trust_line`, `token`, `to`, `has_account`, `amount`).
    pub fn new_single(
        from: StellarAddress,
        operation: StellarOperation,
        fee: u32,
        nonce: i64,
        memo: StellarMemo,
        network_id: u8,
    ) -> Result<Self, TransactionError> {
        Self::new_batch(from, vec![operation], fee, nonce, memo, network_id)
    }

    /// Creates parameters for a multi-operation Stellar batch transaction (`1..=100` operations).
    ///
    /// Validates operation count (`1..=100`), amounts, asset codes, addresses, fee (`> 0`),
    /// nonce (`>= 0`, no overflow on `+ 1`), memo, and `network_id`.
    ///
    /// When `operations.len() == 1`, legacy single-operation fields are also populated from that
    /// operation; when `operations.len() > 1`, legacy single-operation fields are left empty/default.
    pub fn new_batch(
        from: StellarAddress,
        operations: Vec<StellarOperation>,
        fee: u32,
        nonce: i64,
        memo: StellarMemo,
        network_id: u8,
    ) -> Result<Self, TransactionError> {
        let (trust_line, token, to, has_account, amount) = if operations.len() == 1 {
            legacy_fields_from_operation(&operations[0])
        } else {
            empty_legacy_fields()
        };

        let params = Self {
            trust_line,
            token,
            from,
            to,
            has_account,
            amount,
            fee,
            nonce,
            memo,
            network_id,
            operations: Some(operations),
        };
        params.validate()?;
        Ok(params)
    }

    fn legacy_operation(&self) -> StellarOperation {
        if let Some(trust_line) = &self.trust_line {
            return StellarOperation::ChangeTrust(trust_line.clone());
        }
        match &self.token {
            Some(token) => StellarOperation::TokenTransfer {
                token: token.clone(),
                to: self.to.clone(),
                amount: self.amount,
            },
            None => StellarOperation::NativeTransfer {
                to: self.to.clone(),
                amount: self.amount,
                has_account: self.has_account,
            },
        }
    }

    /// Returns the resolved list of operations (`1..=100`) for this transaction,
    /// handling both explicit `operations: Some(...)` and legacy single-op `operations: None`.
    pub fn operations(&self) -> Result<Vec<StellarOperation>, TransactionError> {
        match &self.operations {
            Some(ops) => {
                if ops.is_empty() {
                    return Err(TransactionError::Message(
                        "Transaction must contain at least 1 operation".to_string(),
                    ));
                }
                if ops.len() > MAX_STELLAR_OPERATIONS {
                    return Err(TransactionError::Message(format!(
                        "Transaction cannot exceed {} operations, got {}",
                        MAX_STELLAR_OPERATIONS,
                        ops.len()
                    )));
                }
                Ok(ops.clone())
            }
            None => Ok(vec![self.legacy_operation()]),
        }
    }

    /// Returns `true` when this transaction carries more than one operation.
    pub fn is_batch(&self) -> bool {
        self.operations.as_ref().is_some_and(|ops| ops.len() > 1)
    }

    /// Validates all transaction-level and operation-level Stellar protocol invariants.
    pub fn validate(&self) -> Result<(), TransactionError> {
        let _ = network_passphrase(self.network_id)?;
        let _ = self.build_tx()?;
        Ok(())
    }

    fn build_tx(&self) -> Result<Tx, TransactionError> {
        if self.fee == 0 {
            return Err(TransactionError::Message(
                "Transaction fee must be greater than 0".to_string(),
            ));
        }
        if self.nonce < 0 {
            return Err(TransactionError::Message(format!(
                "Invalid nonce: must be non-negative, got {}",
                self.nonce
            )));
        }
        let seq_num = self
            .nonce
            .checked_add(1)
            .ok_or_else(|| TransactionError::Message("Nonce overflow".to_string()))?;

        let ops = self.operations()?;
        if ops.len() > 1 && ops.iter().any(StellarOperation::is_soroban) {
            return Err(TransactionError::Message(
                "Soroban operations cannot be combined in a multi-operation batch transaction"
                    .to_string(),
            ));
        }

        let mut xdr_ops = Vec::with_capacity(ops.len());
        for op in &ops {
            xdr_ops.push(Operation {
                source_account: None,
                body: op.to_operation_body(&self.from)?,
            });
        }

        let operations = VecM::try_from(xdr_ops)
            .map_err(|e| TransactionError::Crate("to_bytes", format!("{e:?}")))?;

        Ok(Tx {
            source_account: self.from.to_muxed_account()?,
            fee: self.fee,
            seq_num: SequenceNumber(seq_num),
            cond: Preconditions::None,
            memo: self.memo.to_memo()?,
            ext: TransactionExt::V0,
            operations,
        })
    }

    fn from_xdr_tx(tx: &Tx, network_id: u8) -> Result<Self, TransactionError> {
        if tx.cond != Preconditions::None {
            return Err(TransactionError::Message(
                "Unsupported transaction preconditions: only Preconditions::None is supported"
                    .to_string(),
            ));
        }
        if tx.ext != TransactionExt::V0 {
            return Err(TransactionError::Message(
                "Unsupported transaction extension: only TransactionExt::V0 is supported"
                    .to_string(),
            ));
        }
        if tx.fee == 0 {
            return Err(TransactionError::Message(
                "Transaction fee must be greater than 0".to_string(),
            ));
        }
        if tx.operations.is_empty() {
            return Err(TransactionError::Message(
                "Transaction must contain at least 1 operation".to_string(),
            ));
        }
        if tx.operations.len() > MAX_STELLAR_OPERATIONS {
            return Err(TransactionError::Message(format!(
                "Transaction cannot exceed {} operations, got {}",
                MAX_STELLAR_OPERATIONS,
                tx.operations.len()
            )));
        }
        if tx.seq_num.0 <= 0 {
            return Err(TransactionError::Message(format!(
                "Invalid sequence number: {}",
                tx.seq_num.0
            )));
        }
        let nonce =
            tx.seq_num.0.checked_sub(1).ok_or_else(|| {
                TransactionError::Message("Sequence number underflow".to_string())
            })?;

        let from = StellarAddress::from_muxed_account(&tx.source_account)?;
        let fee = tx.fee;
        let memo = StellarMemo::from_memo(&tx.memo)?;

        let mut operations = Vec::with_capacity(tx.operations.len());
        for op in tx.operations.iter() {
            if op.source_account.is_some() {
                return Err(TransactionError::Message(
                    "Per-operation source_account override is not supported".to_string(),
                ));
            }
            operations.push(StellarOperation::from_operation_body(&op.body)?);
        }

        if operations.len() > 1 && operations.iter().any(StellarOperation::is_soroban) {
            return Err(TransactionError::Message(
                "Soroban operations cannot be combined in a multi-operation batch transaction"
                    .to_string(),
            ));
        }

        let (trust_line, token, to, has_account, amount) = if operations.len() == 1 {
            legacy_fields_from_operation(&operations[0])
        } else {
            empty_legacy_fields()
        };

        let params = Self {
            trust_line,
            token,
            from,
            to,
            has_account,
            amount,
            fee,
            nonce,
            memo,
            network_id,
            operations: Some(operations),
        };
        params.validate()?;
        Ok(params)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StellarTransaction {
    pub params: StellarTransactionParameters,
    pub signatures: Option<Vec<Vec<u8>>>,
}

impl StellarTransaction {
    fn encode_signature_payload(network_id: u8, tx: Tx) -> Result<Vec<u8>, TransactionError> {
        let passphrase = network_passphrase(network_id)?;
        let payload = TransactionSignaturePayload {
            network_id: Hash(sha256(passphrase.as_bytes())),
            tagged_transaction: TransactionSignaturePayloadTaggedTransaction::Tx(tx),
        };

        payload
            .to_xdr(Limits::none())
            .map_err(|e| TransactionError::Crate("to_bytes", format!("{e:?}")))
    }

    /// Serializes this transaction as an unsigned Stellar `TransactionEnvelope` (`Tx` v1 with
    /// zero signatures), matching standard Stellar/Horizon unsigned envelope XDR format.
    pub fn to_unsigned_envelope_bytes(&self) -> Result<Vec<u8>, TransactionError> {
        let _ = network_passphrase(self.params.network_id)?;
        let tx = self.params.build_tx()?;
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: VecM::default(),
        });

        envelope
            .to_xdr(Limits::none())
            .map_err(|e| TransactionError::Crate("to_unsigned_envelope_bytes", format!("{e:?}")))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StellarTransactionId {
    pub txid: Vec<u8>,
}

impl TransactionId for StellarTransactionId {}

impl fmt::Display for StellarTransactionId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "0x{}", hex::encode(&self.txid))
    }
}

impl Transaction for StellarTransaction {
    type Address = StellarAddress;
    type Format = StellarFormat;
    type PublicKey = StellarPublicKey;
    type TransactionId = StellarTransactionId;
    type TransactionParameters = StellarTransactionParameters;

    fn new(params: &Self::TransactionParameters) -> Result<Self, anychain_core::TransactionError> {
        params.validate()?;
        Ok(Self {
            params: params.clone(),
            signatures: None,
        })
    }

    fn sign(&mut self, rs: Vec<u8>, _: u8) -> Result<Vec<u8>, anychain_core::TransactionError> {
        if rs.len() != 64 {
            return Err(TransactionError::Message(format!(
                "Invalid signature length: {}",
                rs.len()
            )));
        }
        self.params.validate()?;
        self.signatures = Some(vec![rs]);
        self.to_bytes()
    }

    fn to_bytes(&self) -> Result<Vec<u8>, TransactionError> {
        let _ = network_passphrase(self.params.network_id)?;
        let tx = self.params.build_tx()?;

        match &self.signatures {
            Some(sigs) => {
                if sigs.is_empty() {
                    return Err(TransactionError::Message(
                        "Transaction signatures cannot be empty".to_string(),
                    ));
                }
                let mut hint = [0u8; 4];
                let pk = self.params.from.to_array()?;
                hint.copy_from_slice(&pk[28..]);
                let hint = SignatureHint(hint);

                let mut decorated_sigs = Vec::with_capacity(sigs.len());
                for sig in sigs {
                    if sig.len() != 64 {
                        return Err(TransactionError::Message(format!(
                            "Invalid signature length: {}",
                            sig.len()
                        )));
                    }
                    let sig = BytesM::try_from(sig.clone())
                        .map_err(|e| TransactionError::Crate("to_bytes", format!("{e:?}")))?;
                    decorated_sigs.push(DecoratedSignature {
                        hint: hint.clone(),
                        signature: Signature(sig),
                    });
                }

                let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
                    tx,
                    signatures: VecM::try_from(decorated_sigs)
                        .map_err(|e| TransactionError::Crate("to_bytes", format!("{e:?}")))?,
                });

                envelope
                    .to_xdr(Limits::none())
                    .map_err(|e| TransactionError::Crate("to_bytes", format!("{e:?}")))
            }
            None => Self::encode_signature_payload(self.params.network_id, tx),
        }
    }

    fn from_bytes(tx: &[u8]) -> Result<Self, TransactionError> {
        if let Ok(envelope) = TransactionEnvelope::from_xdr(tx, Limits::none()) {
            return match envelope {
                TransactionEnvelope::Tx(TransactionV1Envelope { tx, signatures }) => {
                    // Network ID is not included in TransactionEnvelope; default to 0 (mainnet).
                    let params = StellarTransactionParameters::from_xdr_tx(&tx, 0)?;
                    let signatures = if signatures.is_empty() {
                        None
                    } else {
                        let mut decoded_sigs = Vec::with_capacity(signatures.len());
                        for s in signatures.iter() {
                            if s.signature.0.len() != 64 {
                                return Err(TransactionError::Message(format!(
                                    "Invalid signature length: {}",
                                    s.signature.0.len()
                                )));
                            }
                            decoded_sigs.push(s.signature.0.to_vec());
                        }
                        Some(decoded_sigs)
                    };
                    Ok(Self { params, signatures })
                }
                _ => Err(TransactionError::Message(
                    "Unsupported transaction envelope type".to_string(),
                )),
            };
        }

        let payload = TransactionSignaturePayload::from_xdr(tx, Limits::none())
            .map_err(|e| TransactionError::Crate("from_bytes", format!("{e:?}")))?;
        let network_id = network_id_from_hash(&payload.network_id.0)?;

        match payload.tagged_transaction {
            TransactionSignaturePayloadTaggedTransaction::Tx(tx) => {
                let params = StellarTransactionParameters::from_xdr_tx(&tx, network_id)?;
                Ok(Self {
                    params,
                    signatures: None,
                })
            }
            _ => Err(TransactionError::Message(
                "Unsupported transaction envelope type".to_string(),
            )),
        }
    }

    fn to_transaction_id(&self) -> Result<Self::TransactionId, TransactionError> {
        let tx = self.params.build_tx()?;
        let stream = Self::encode_signature_payload(self.params.network_id, tx)?;
        let txid = sha256(&stream).to_vec();
        Ok(StellarTransactionId { txid })
    }
}

impl FromStr for StellarTransaction {
    type Err = TransactionError;

    fn from_str(tx: &str) -> Result<Self, Self::Err> {
        let tx = STANDARD
            .decode(tx)
            .map_err(|e| TransactionError::Message(e.to_string()))?;
        StellarTransaction::from_bytes(&tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, Verifier};

    const ADDR_ALICE: &str = "GDB7S3TDJIJSHHRZ3FNFGSAXH7JNXN44PXPPOG6ISIRMPMNFZHBS2AHQ";
    const ADDR_BOB: &str = "GAVMFTW4Y7EFICACWXKKDEIOKAD3YNXUPMZ77VLDRRZB25FJSHLU6WZR";
    const ADDR_CHARLIE: &str = "GCBPW7BGRTLQFMC4O4KQHJAVIUDTUBAD6IG3FQMUGECWXH23CL5ZBTP3";
    const ADDR_DAVE: &str = "GCQNSH54USZXWWQRAIXA4RJN2SIAX746VLH36AAKXZO5XNOL4NZJQDFY";
    const ADDR_ISSUER_USDC: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";

    fn dummy_sig() -> Vec<u8> {
        let mut sig = vec![0u8; 64];
        sig[31] = 1;
        sig[63] = 2;
        sig
    }

    fn keypair_from_seed(seed_byte: u8) -> (SigningKey, StellarAddress) {
        let signing_key = SigningKey::from_bytes(&[seed_byte; 32]);
        let verifying_key = signing_key.verifying_key();
        let addr = StellarAddress::from_array(*verifying_key.as_bytes()).unwrap();
        (signing_key, addr)
    }

    fn generated_address(index: u32) -> StellarAddress {
        let mut seed = [0u8; 32];
        seed[0..4].copy_from_slice(&index.to_be_bytes());
        seed[4] = 0xA5;
        let signing_key = SigningKey::from_bytes(&seed);
        StellarAddress::from_array(*signing_key.verifying_key().as_bytes()).unwrap()
    }

    #[test]
    fn test_legacy_single_op_xlm_payment_backwards_compat() {
        let legacy_params = StellarTransactionParameters {
            trust_line: None,
            token: None,
            from: StellarAddress(ADDR_ALICE.to_string()),
            to: StellarAddress(ADDR_BOB.to_string()),
            has_account: true,
            amount: 25_000_000,
            fee: 100_000,
            nonce: 1000,
            memo: StellarMemo::Text("single_pay".to_string()),
            network_id: 0,
            operations: None,
        };

        let new_single_params = StellarTransactionParameters::new_single(
            StellarAddress(ADDR_ALICE.to_string()),
            StellarOperation::payment(StellarAddress(ADDR_BOB.to_string()), 25_000_000),
            100_000,
            1000,
            StellarMemo::Text("single_pay".to_string()),
            0,
        )
        .unwrap();

        let mut legacy_tx = StellarTransaction::new(&legacy_params).unwrap();
        let mut single_tx = StellarTransaction::new(&new_single_params).unwrap();

        assert_eq!(legacy_tx.to_bytes().unwrap(), single_tx.to_bytes().unwrap());
        assert_eq!(
            legacy_tx.to_transaction_id().unwrap(),
            single_tx.to_transaction_id().unwrap()
        );

        let signed = legacy_tx.sign(dummy_sig(), 0).unwrap();
        let single_signed = single_tx.sign(dummy_sig(), 0).unwrap();
        assert_eq!(signed, single_signed);

        let decoded = StellarTransaction::from_str(&STANDARD.encode(&signed)).unwrap();
        assert!(!decoded.params.is_batch());
        assert_eq!(decoded.params.from.0, ADDR_ALICE);
        assert_eq!(decoded.params.to.0, ADDR_BOB);
        assert_eq!(decoded.params.amount, 25_000_000);
        assert!(decoded.params.has_account);
        assert_eq!(decoded.params.token, None);
        assert_eq!(decoded.params.trust_line, None);
        assert_eq!(decoded.params.fee, 100_000);
        assert_eq!(decoded.params.nonce, 1000);
        assert_eq!(decoded.params.memo, StellarMemo::Text("single_pay".into()));
        assert_eq!(decoded.signatures, Some(vec![dummy_sig()]));
        assert_eq!(
            decoded.params.operations.as_deref(),
            Some(
                &[StellarOperation::NativeTransfer {
                    to: StellarAddress(ADDR_BOB.to_string()),
                    amount: 25_000_000,
                    has_account: true,
                }][..]
            )
        );
        assert_eq!(decoded.to_bytes().unwrap(), signed);
    }

    #[test]
    fn test_legacy_single_op_create_account() {
        let params = StellarTransactionParameters {
            trust_line: None,
            token: None,
            from: StellarAddress(ADDR_ALICE.to_string()),
            to: StellarAddress(ADDR_BOB.to_string()),
            has_account: false,
            amount: 10_000_000,
            fee: 100_000,
            nonce: 42,
            memo: StellarMemo::Id(987654321),
            network_id: 0,
            operations: None,
        };

        let mut tx = StellarTransaction::new(&params).unwrap();
        let signed = tx.sign(dummy_sig(), 0).unwrap();

        let env = TransactionEnvelope::from_xdr(&signed, Limits::none()).unwrap();
        match env {
            TransactionEnvelope::Tx(v1) => {
                assert_eq!(v1.tx.operations.len(), 1);
                assert_eq!(v1.tx.seq_num, SequenceNumber(43));
                assert!(matches!(
                    v1.tx.operations[0].body,
                    OperationBody::CreateAccount(CreateAccountOp {
                        starting_balance: 10_000_000,
                        ..
                    })
                ));
            }
            _ => panic!("expected TransactionV1Envelope"),
        }

        let decoded = StellarTransaction::from_bytes(&signed).unwrap();
        assert_eq!(decoded.params.to.0, ADDR_BOB);
        assert_eq!(decoded.params.amount, 10_000_000);
        assert!(!decoded.params.has_account);
        assert_eq!(decoded.params.memo, StellarMemo::Id(987654321));
        assert_eq!(decoded.params.nonce, 42);
        assert_eq!(
            decoded.params.operations().unwrap(),
            vec![StellarOperation::create_account(
                StellarAddress(ADDR_BOB.to_string()),
                10_000_000
            )]
        );
    }

    #[test]
    fn test_legacy_single_op_classic_token_4_and_12() {
        for asset_code in ["USDC", "LONGASSET123"] {
            let token = StellarToken::Classic {
                asset_code: asset_code.to_string(),
                issuer: StellarAddress(ADDR_ISSUER_USDC.to_string()),
            };
            let params = StellarTransactionParameters {
                trust_line: None,
                token: Some(token.clone()),
                from: StellarAddress(ADDR_CHARLIE.to_string()),
                to: StellarAddress(ADDR_DAVE.to_string()),
                has_account: true,
                amount: 50_000_000,
                fee: 100_000,
                nonce: 17_703_640_445_747_200,
                memo: StellarMemo::Text("my_memo".to_string()),
                network_id: 0,
                operations: None,
            };

            let mut tx = StellarTransaction::new(&params).unwrap();
            let signed = tx.sign(dummy_sig(), 0).unwrap();
            let decoded = StellarTransaction::from_str(&STANDARD.encode(&signed)).unwrap();

            assert_eq!(decoded.params.token, Some(token.clone()));
            assert_eq!(decoded.params.to.0, ADDR_DAVE);
            assert_eq!(decoded.params.amount, 50_000_000);
            assert!(decoded.params.has_account);
            assert_eq!(decoded.params.trust_line, None);
            assert_eq!(
                decoded.params.operations().unwrap(),
                vec![StellarOperation::TokenTransfer {
                    token,
                    to: StellarAddress(ADDR_DAVE.to_string()),
                    amount: 50_000_000,
                }]
            );
        }
    }

    #[test]
    fn test_legacy_single_op_change_trust() {
        for (asset_code, limit) in [
            ("USDC", i64::MAX),
            ("USDC", 800_000_000_000),
            ("USDC", 0),
            ("STELLARUSD12", 500_000),
        ] {
            let trust_line = StellarTrustLine {
                asset_code: asset_code.to_string(),
                issuer: StellarAddress(ADDR_ISSUER_USDC.to_string()),
                limit,
            };
            let params = StellarTransactionParameters {
                trust_line: Some(trust_line.clone()),
                token: None,
                from: StellarAddress(ADDR_CHARLIE.to_string()),
                to: StellarAddress(ADDR_ISSUER_USDC.to_string()),
                has_account: true,
                amount: 0,
                fee: 100_000,
                nonce: 17_703_640_445_747_200,
                memo: StellarMemo::None,
                network_id: 0,
                operations: None,
            };

            let mut tx = StellarTransaction::new(&params).unwrap();
            let signed = tx.sign(dummy_sig(), 0).unwrap();
            let decoded = StellarTransaction::from_bytes(&signed).unwrap();

            assert_eq!(decoded.params.trust_line, Some(trust_line.clone()));
            assert_eq!(decoded.params.to.0, ADDR_ISSUER_USDC);
            assert_eq!(decoded.params.amount, 0);
            assert!(decoded.params.has_account);
            assert_eq!(decoded.params.token, None);
            assert_eq!(
                decoded.params.operations().unwrap(),
                vec![StellarOperation::ChangeTrust(trust_line)]
            );
        }
    }

    #[test]
    fn test_decode_existing_real_cregis_fixture() {
        let raw_b64 = "AAAAAgAAAACC+3wmjNcCsFx3FQOkFUUHOgQD8g2ywZQxBWufWxL7kAAPQkAAPuVeAAAAAQAAAAAAAAABAAAAB215X21lbW8AAAAAAQAAAAAAAAAAAAAAAKDZH7yks3taEQIuDkUt1JAL/56qz78ACr5d27XL43KYAAAAAB3NZQAAAAAAAAAAAVsS+5AAAABAno/yWp9u+z+DTnU8IJohQpYjY5psDalorDhEezApZmNURspZgpl9bm4fF32DRnsDS+hjlyBT6HYoSs86EYv8CQ==";
        let decoded = StellarTransaction::from_str(raw_b64).unwrap();
        assert!(!decoded.params.is_batch());
        assert_eq!(decoded.params.fee, 1_000_000);
        assert_eq!(decoded.params.nonce, 17_703_640_445_747_200);
        assert_eq!(decoded.params.memo, StellarMemo::Text("my_memo".into()));
        assert!(!decoded.params.has_account);
        assert_eq!(decoded.params.amount, 500_000_000);
        assert!(decoded.signatures.is_some());
        assert_eq!(decoded.params.operations().unwrap().len(), 1);
        assert_eq!(STANDARD.encode(decoded.to_bytes().unwrap()), raw_b64);
    }

    #[test]
    fn test_batch_multi_op_xlm_transfers() {
        let ops = vec![
            StellarOperation::payment(StellarAddress(ADDR_BOB.to_string()), 10_000_000),
            StellarOperation::payment(StellarAddress(ADDR_CHARLIE.to_string()), 25_000_000),
            StellarOperation::payment(StellarAddress(ADDR_DAVE.to_string()), 50_000_000),
        ];

        let params = StellarTransactionParameters::new_batch(
            StellarAddress(ADDR_ALICE.to_string()),
            ops.clone(),
            300,
            500,
            StellarMemo::Text("batch_xlm".to_string()),
            0,
        )
        .unwrap();
        assert!(params.is_batch());

        let mut tx = StellarTransaction::new(&params).unwrap();
        let signed = tx.sign(dummy_sig(), 0).unwrap();

        let env = TransactionEnvelope::from_xdr(&signed, Limits::none()).unwrap();
        match env {
            TransactionEnvelope::Tx(v1) => {
                assert_eq!(v1.tx.fee, 300);
                assert_eq!(v1.tx.seq_num, SequenceNumber(501));
                assert_eq!(v1.tx.operations.len(), 3);
                for (i, expected_amount) in
                    [10_000_000i64, 25_000_000, 50_000_000].iter().enumerate()
                {
                    match &v1.tx.operations[i].body {
                        OperationBody::Payment(p) => {
                            assert_eq!(p.asset, Asset::Native);
                            assert_eq!(p.amount, *expected_amount);
                        }
                        other => panic!("expected native Payment at {}, got {:?}", i, other),
                    }
                }
            }
            _ => panic!("expected TransactionV1Envelope"),
        }

        let decoded = StellarTransaction::from_str(&STANDARD.encode(&signed)).unwrap();
        assert!(decoded.params.is_batch());
        assert_eq!(decoded.params, params);
        assert_eq!(decoded.params.operations().unwrap(), ops);
        assert_eq!(decoded.signatures, Some(vec![dummy_sig()]));
        assert_eq!(decoded.to_bytes().unwrap(), signed);
    }

    #[test]
    fn test_batch_multi_op_token_transfers() {
        let ops = vec![
            StellarOperation::classic_payment(
                "USDC",
                StellarAddress(ADDR_ISSUER_USDC.to_string()),
                StellarAddress(ADDR_BOB.to_string()),
                100_000_000,
            ),
            StellarOperation::classic_payment(
                "EURT",
                StellarAddress(ADDR_ISSUER_USDC.to_string()),
                StellarAddress(ADDR_CHARLIE.to_string()),
                200_000_000,
            ),
            StellarOperation::classic_payment(
                "LONGTOKEN123",
                StellarAddress(ADDR_DAVE.to_string()),
                StellarAddress(ADDR_BOB.to_string()),
                300_000_000,
            ),
        ];

        let params = StellarTransactionParameters::new_batch(
            StellarAddress(ADDR_ALICE.to_string()),
            ops.clone(),
            30_000,
            777,
            StellarMemo::Id(42),
            0,
        )
        .unwrap();

        let mut tx = StellarTransaction::new(&params).unwrap();
        let signed = tx.sign(dummy_sig(), 0).unwrap();

        let decoded = StellarTransaction::from_bytes(&signed).unwrap();
        assert_eq!(decoded.params, params);
        assert_eq!(decoded.params.operations().unwrap(), ops);
        assert_eq!(decoded.params.fee, 30_000);
        assert_eq!(decoded.params.nonce, 777);
        assert_eq!(decoded.params.memo, StellarMemo::Id(42));
    }

    #[test]
    fn test_batch_mixed_operations_round_trip() {
        let ops = vec![
            StellarOperation::create_account(StellarAddress(ADDR_BOB.to_string()), 20_000_000),
            StellarOperation::payment(StellarAddress(ADDR_CHARLIE.to_string()), 15_000_000),
            StellarOperation::classic_payment(
                "USDC",
                StellarAddress(ADDR_ISSUER_USDC.to_string()),
                StellarAddress(ADDR_DAVE.to_string()),
                50_000_000,
            ),
            StellarOperation::classic_payment(
                "CUSTOMASSET1",
                StellarAddress(ADDR_ISSUER_USDC.to_string()),
                StellarAddress(ADDR_BOB.to_string()),
                75_000_000,
            ),
            StellarOperation::change_trust(
                "USDC",
                StellarAddress(ADDR_ISSUER_USDC.to_string()),
                i64::MAX,
            ),
            StellarOperation::change_trust(
                "OLDTOKEN1234",
                StellarAddress(ADDR_ISSUER_USDC.to_string()),
                0,
            ),
        ];

        let params = StellarTransactionParameters::new_batch(
            StellarAddress(ADDR_ALICE.to_string()),
            ops.clone(),
            60_000,
            123_456,
            StellarMemo::Text("mixed_batch".to_string()),
            0,
        )
        .unwrap();

        let mut tx = StellarTransaction::new(&params).unwrap();

        // Unsigned signature payload round-trip
        let unsigned_payload = tx.to_bytes().unwrap();
        let decoded_payload = StellarTransaction::from_bytes(&unsigned_payload).unwrap();
        assert_eq!(decoded_payload.params, params);
        assert_eq!(decoded_payload.signatures, None);
        assert_eq!(decoded_payload.to_bytes().unwrap(), unsigned_payload);

        // Unsigned TransactionEnvelope round-trip
        let unsigned_env = tx.to_unsigned_envelope_bytes().unwrap();
        let decoded_unsigned_env =
            StellarTransaction::from_str(&STANDARD.encode(&unsigned_env)).unwrap();
        assert_eq!(decoded_unsigned_env.params, params);
        assert_eq!(decoded_unsigned_env.signatures, None);
        assert_eq!(
            decoded_unsigned_env.to_unsigned_envelope_bytes().unwrap(),
            unsigned_env
        );

        // Signed TransactionEnvelope round-trip
        let signed = tx.sign(dummy_sig(), 0).unwrap();
        let decoded_signed = StellarTransaction::from_str(&STANDARD.encode(&signed)).unwrap();
        assert_eq!(decoded_signed.params, params);
        assert_eq!(decoded_signed.params.operations().unwrap(), ops);
        assert_eq!(decoded_signed.signatures, Some(vec![dummy_sig()]));
        assert_eq!(decoded_signed.to_bytes().unwrap(), signed);

        // Verify exact XDR operation sequence
        let env = TransactionEnvelope::from_xdr(&signed, Limits::none()).unwrap();
        match env {
            TransactionEnvelope::Tx(v1) => {
                assert_eq!(v1.tx.operations.len(), 6);
                assert!(matches!(
                    v1.tx.operations[0].body,
                    OperationBody::CreateAccount(_)
                ));
                assert!(matches!(
                    v1.tx.operations[1].body,
                    OperationBody::Payment(PaymentOp {
                        asset: Asset::Native,
                        ..
                    })
                ));
                assert!(matches!(
                    v1.tx.operations[2].body,
                    OperationBody::Payment(PaymentOp {
                        asset: Asset::CreditAlphanum4(_),
                        ..
                    })
                ));
                assert!(matches!(
                    v1.tx.operations[3].body,
                    OperationBody::Payment(PaymentOp {
                        asset: Asset::CreditAlphanum12(_),
                        ..
                    })
                ));
                assert!(matches!(
                    v1.tx.operations[4].body,
                    OperationBody::ChangeTrust(ChangeTrustOp {
                        line: ChangeTrustAsset::CreditAlphanum4(_),
                        limit: i64::MAX,
                    })
                ));
                assert!(matches!(
                    v1.tx.operations[5].body,
                    OperationBody::ChangeTrust(ChangeTrustOp {
                        line: ChangeTrustAsset::CreditAlphanum12(_),
                        limit: 0,
                    })
                ));
            }
            _ => panic!("expected TransactionV1Envelope"),
        }
    }

    #[test]
    fn test_batch_100_operations_max_boundary_with_ed25519_signing() {
        let (signing_key, from_addr) = keypair_from_seed(7);
        let issuer = StellarAddress(ADDR_ISSUER_USDC.to_string());

        let mut ops = Vec::with_capacity(MAX_STELLAR_OPERATIONS);
        for i in 0..MAX_STELLAR_OPERATIONS {
            let recipient = generated_address(i as u32 + 1);
            let amount = ((i as i64) + 1) * 1_000_000;
            let op = match i % 4 {
                0 => StellarOperation::payment(recipient, amount),
                1 => StellarOperation::create_account(recipient, amount + 10_000_000),
                2 => StellarOperation::classic_payment("USDC", issuer.clone(), recipient, amount),
                _ => StellarOperation::change_trust(
                    format!("TOK{:02}", i),
                    issuer.clone(),
                    if i == 99 { 0 } else { amount * 10 },
                ),
            };
            ops.push(op);
        }
        assert_eq!(ops.len(), 100);

        let params = StellarTransactionParameters::new_batch(
            from_addr.clone(),
            ops.clone(),
            10_000,
            999_999,
            StellarMemo::Text("batch_100".to_string()),
            0,
        )
        .unwrap();

        let mut tx = StellarTransaction::new(&params).unwrap();
        let txid_before = tx.to_transaction_id().unwrap();
        assert_eq!(txid_before.txid.len(), 32);

        let ed_sig: Ed25519Signature = signing_key.sign(&txid_before.txid);
        let sig_bytes = ed_sig.to_bytes().to_vec();
        let signed_bytes = tx.sign(sig_bytes.clone(), 0).unwrap();

        // txid must remain identical after signing
        let txid_after = tx.to_transaction_id().unwrap();
        assert_eq!(txid_before, txid_after);

        // Verify XDR signature hint & cryptographic Ed25519 signature
        let env = TransactionEnvelope::from_xdr(&signed_bytes, Limits::none()).unwrap();
        match env {
            TransactionEnvelope::Tx(v1) => {
                assert_eq!(v1.tx.operations.len(), 100);
                assert_eq!(v1.signatures.len(), 1);
                let pub_bytes = signing_key.verifying_key().to_bytes();
                assert_eq!(v1.signatures[0].hint.0, pub_bytes[28..32]);
                assert_eq!(
                    v1.signatures[0].signature.0.as_slice(),
                    sig_bytes.as_slice()
                );
                let raw_sig: [u8; 64] = v1.signatures[0].signature.0.as_slice().try_into().unwrap();
                signing_key
                    .verifying_key()
                    .verify(&txid_before.txid, &Ed25519Signature::from_bytes(&raw_sig))
                    .unwrap();
            }
            _ => panic!("expected TransactionV1Envelope"),
        }

        // Round-trip decode via both from_bytes and from_str
        let decoded_bytes = StellarTransaction::from_bytes(&signed_bytes).unwrap();
        let decoded_str = StellarTransaction::from_str(&STANDARD.encode(&signed_bytes)).unwrap();
        assert_eq!(decoded_bytes, decoded_str);
        assert_eq!(decoded_bytes.params, params);
        assert_eq!(decoded_bytes.params.operations().unwrap(), ops);
        assert_eq!(decoded_bytes.signatures, Some(vec![sig_bytes]));
        assert_eq!(decoded_bytes.to_bytes().unwrap(), signed_bytes);
        assert_eq!(decoded_bytes.to_transaction_id().unwrap(), txid_before);
    }

    #[test]
    fn test_batch_empty_and_over_limit_rejected() {
        let from = StellarAddress(ADDR_ALICE.to_string());
        let to = StellarAddress(ADDR_BOB.to_string());

        // 0 operations via constructor
        let err = StellarTransactionParameters::new_batch(
            from.clone(),
            vec![],
            100,
            1,
            StellarMemo::None,
            0,
        )
        .unwrap_err();
        assert!(err.to_string().contains("at least 1 operation"));

        // 0 operations via direct struct construction (must NOT fall back to legacy fields!)
        let empty_params = StellarTransactionParameters {
            trust_line: None,
            token: None,
            from: from.clone(),
            to: to.clone(),
            has_account: true,
            amount: 10_000_000,
            fee: 100,
            nonce: 1,
            memo: StellarMemo::None,
            network_id: 0,
            operations: Some(vec![]),
        };
        assert!(StellarTransaction::new(&empty_params).is_err());

        // 101 operations via constructor and direct struct construction
        let ops_101: Vec<StellarOperation> = (0..101)
            .map(|i| StellarOperation::payment(to.clone(), (i as i64) + 1))
            .collect();
        let err = StellarTransactionParameters::new_batch(
            from.clone(),
            ops_101.clone(),
            10_100,
            1,
            StellarMemo::None,
            0,
        )
        .unwrap_err();
        assert!(err.to_string().contains("100"));

        let over_params = StellarTransactionParameters {
            trust_line: None,
            token: None,
            from: from.clone(),
            to: to.clone(),
            has_account: true,
            amount: 10_000_000,
            fee: 10_100,
            nonce: 1,
            memo: StellarMemo::None,
            network_id: 0,
            operations: Some(ops_101),
        };
        assert!(StellarTransaction::new(&over_params).is_err());

        // Raw XDR envelope with 0 operations must return Err, not panic
        let zero_op_env = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: Tx {
                source_account: from.to_muxed_account().unwrap(),
                fee: 100,
                seq_num: SequenceNumber(2),
                cond: Preconditions::None,
                memo: Memo::None,
                operations: VecM::default(),
                ext: TransactionExt::V0,
            },
            signatures: VecM::default(),
        });
        let zero_op_bytes = zero_op_env.to_xdr(Limits::none()).unwrap();
        assert!(StellarTransaction::from_bytes(&zero_op_bytes).is_err());
    }

    #[test]
    fn test_network_id_mainnet_and_testnet_txid() {
        let ops = vec![
            StellarOperation::payment(StellarAddress(ADDR_BOB.to_string()), 10_000_000),
            StellarOperation::payment(StellarAddress(ADDR_CHARLIE.to_string()), 20_000_000),
        ];

        let mainnet_params = StellarTransactionParameters::new_batch(
            StellarAddress(ADDR_ALICE.to_string()),
            ops.clone(),
            200,
            10,
            StellarMemo::Text("net_test".to_string()),
            0,
        )
        .unwrap();
        let testnet_params = StellarTransactionParameters::new_batch(
            StellarAddress(ADDR_ALICE.to_string()),
            ops,
            200,
            10,
            StellarMemo::Text("net_test".to_string()),
            1,
        )
        .unwrap();

        let mut mainnet_tx = StellarTransaction::new(&mainnet_params).unwrap();
        let mut testnet_tx = StellarTransaction::new(&testnet_params).unwrap();

        let mainnet_id = mainnet_tx.to_transaction_id().unwrap();
        let testnet_id = testnet_tx.to_transaction_id().unwrap();
        assert_ne!(mainnet_id, testnet_id);

        // Cross-check exact Stellar signature payload hash formula
        let raw_tx_xdr = mainnet_params
            .build_tx()
            .unwrap()
            .to_xdr(Limits::none())
            .unwrap();
        for (passphrase, expected_id) in [
            (MAINNET_NETWORK_ID, &mainnet_id),
            (TESTNET_NETWORK_ID, &testnet_id),
        ] {
            let mut preimage = Vec::new();
            preimage.extend_from_slice(&sha256(passphrase.as_bytes()));
            preimage.extend_from_slice(&2u32.to_be_bytes()); // ENVELOPE_TYPE_TX = 2
            preimage.extend_from_slice(&raw_tx_xdr);
            assert_eq!(expected_id.txid, sha256(&preimage).to_vec());
        }

        // Unsigned signature payload round-trip recovers network_id accurately
        let decoded_testnet =
            StellarTransaction::from_bytes(&testnet_tx.to_bytes().unwrap()).unwrap();
        assert_eq!(decoded_testnet.params.network_id, 1);
        assert_eq!(decoded_testnet.to_transaction_id().unwrap(), testnet_id);

        // Signing does not change transaction ID
        let _ = mainnet_tx.sign(dummy_sig(), 0).unwrap();
        let _ = testnet_tx.sign(dummy_sig(), 0).unwrap();
        assert_eq!(mainnet_tx.to_transaction_id().unwrap(), mainnet_id);
        assert_eq!(testnet_tx.to_transaction_id().unwrap(), testnet_id);

        // Invalid network_id rejected
        assert!(StellarTransactionParameters::new_single(
            StellarAddress(ADDR_ALICE.to_string()),
            StellarOperation::payment(StellarAddress(ADDR_BOB.to_string()), 1),
            100,
            1,
            StellarMemo::None,
            2,
        )
        .is_err());
    }

    #[test]
    fn test_nonce_boundaries_and_overflow_safety() {
        let from = StellarAddress(ADDR_ALICE.to_string());
        let op = StellarOperation::payment(StellarAddress(ADDR_BOB.to_string()), 1_000_000);

        // nonce = 0 -> seq_num = 1 -> decodes back to 0
        let p0 = StellarTransactionParameters::new_single(
            from.clone(),
            op.clone(),
            100,
            0,
            StellarMemo::None,
            0,
        )
        .unwrap();
        let mut tx0 = StellarTransaction::new(&p0).unwrap();
        let signed0 = tx0.sign(dummy_sig(), 0).unwrap();
        assert_eq!(
            StellarTransaction::from_bytes(&signed0)
                .unwrap()
                .params
                .nonce,
            0
        );

        // nonce = i64::MAX - 1 -> seq_num = i64::MAX -> decodes back to i64::MAX - 1
        let p_max = StellarTransactionParameters::new_single(
            from.clone(),
            op.clone(),
            100,
            i64::MAX - 1,
            StellarMemo::None,
            0,
        )
        .unwrap();
        let mut tx_max = StellarTransaction::new(&p_max).unwrap();
        let signed_max = tx_max.sign(dummy_sig(), 0).unwrap();
        assert_eq!(
            StellarTransaction::from_bytes(&signed_max)
                .unwrap()
                .params
                .nonce,
            i64::MAX - 1
        );

        // nonce = i64::MAX overflows on + 1 -> rejected
        assert!(StellarTransactionParameters::new_single(
            from.clone(),
            op.clone(),
            100,
            i64::MAX,
            StellarMemo::None,
            0,
        )
        .is_err());

        // negative nonce -> rejected
        assert!(StellarTransactionParameters::new_single(
            from.clone(),
            op.clone(),
            100,
            -1,
            StellarMemo::None,
            0,
        )
        .is_err());

        // Decoding envelopes with seq_num <= 0 (including i64::MIN) must return Err, not panic
        for bad_seq in [0i64, -1, i64::MIN] {
            let bad_env = TransactionEnvelope::Tx(TransactionV1Envelope {
                tx: Tx {
                    source_account: from.to_muxed_account().unwrap(),
                    fee: 100,
                    seq_num: SequenceNumber(bad_seq),
                    cond: Preconditions::None,
                    memo: Memo::None,
                    operations: vec![Operation {
                        source_account: None,
                        body: op.to_operation_body(&from).unwrap(),
                    }]
                    .try_into()
                    .unwrap(),
                    ext: TransactionExt::V0,
                },
                signatures: VecM::default(),
            });
            let bytes = bad_env.to_xdr(Limits::none()).unwrap();
            assert!(StellarTransaction::from_bytes(&bytes).is_err());
        }
    }

    #[test]
    fn test_validation_invariants_amounts_fee_assets_memo_and_from_str() {
        let from = StellarAddress(ADDR_ALICE.to_string());
        let to = StellarAddress(ADDR_BOB.to_string());
        let issuer = StellarAddress(ADDR_ISSUER_USDC.to_string());

        // Amount <= 0 rejected for Payment, CreateAccount, Classic Token Payment
        for bad_amount in [0i64, -1, i64::MIN] {
            assert!(StellarTransactionParameters::new_single(
                from.clone(),
                StellarOperation::payment(to.clone(), bad_amount),
                100,
                1,
                StellarMemo::None,
                0,
            )
            .is_err());
            assert!(StellarTransactionParameters::new_single(
                from.clone(),
                StellarOperation::create_account(to.clone(), bad_amount),
                100,
                1,
                StellarMemo::None,
                0,
            )
            .is_err());
            assert!(StellarTransactionParameters::new_single(
                from.clone(),
                StellarOperation::classic_payment("USDC", issuer.clone(), to.clone(), bad_amount),
                100,
                1,
                StellarMemo::None,
                0,
            )
            .is_err());
        }

        // Negative ChangeTrust limit rejected; 0 accepted
        assert!(StellarTransactionParameters::new_single(
            from.clone(),
            StellarOperation::change_trust("USDC", issuer.clone(), -1),
            100,
            1,
            StellarMemo::None,
            0,
        )
        .is_err());
        assert!(StellarTransactionParameters::new_single(
            from.clone(),
            StellarOperation::change_trust("USDC", issuer.clone(), 0),
            100,
            1,
            StellarMemo::None,
            0,
        )
        .is_ok());

        // Fee == 0 rejected
        assert!(StellarTransactionParameters::new_single(
            from.clone(),
            StellarOperation::payment(to.clone(), 100),
            0,
            1,
            StellarMemo::None,
            0,
        )
        .is_err());

        // Invalid asset codes rejected
        for bad_code in ["", "1234567890123", "US-DC", "US DC", "US\0C"] {
            assert!(StellarTransactionParameters::new_single(
                from.clone(),
                StellarOperation::classic_payment(bad_code, issuer.clone(), to.clone(), 100),
                100,
                1,
                StellarMemo::None,
                0,
            )
            .is_err());
            assert!(StellarTransactionParameters::new_single(
                from.clone(),
                StellarOperation::change_trust(bad_code, issuer.clone(), 100),
                100,
                1,
                StellarMemo::None,
                0,
            )
            .is_err());
        }

        // Memo > 28 bytes rejected
        assert!(StellarTransactionParameters::new_single(
            from.clone(),
            StellarOperation::payment(to.clone(), 100),
            100,
            1,
            StellarMemo::Text("a".repeat(29)),
            0,
        )
        .is_err());

        // Invalid signature length rejected
        let params = StellarTransactionParameters::new_single(
            from.clone(),
            StellarOperation::payment(to.clone(), 100),
            100,
            1,
            StellarMemo::None,
            0,
        )
        .unwrap();
        let mut tx = StellarTransaction::new(&params).unwrap();
        assert!(tx.sign(vec![0u8; 63], 0).is_err());
        assert!(tx.sign(vec![0u8; 65], 0).is_err());

        // Invalid base64 in from_str returns Err (no panic)
        assert!(StellarTransaction::from_str("!!!not-valid-base64!!!").is_err());
        assert!(StellarTransaction::from_bytes(&[1, 2, 3]).is_err());
    }

    #[test]
    fn test_soroban_single_op_ok_and_multi_op_rejected() {
        let from = StellarAddress(ADDR_ALICE.to_string());
        let to = StellarAddress(ADDR_BOB.to_string());
        let contract = ContractId(Hash([0x11; 32])).to_string();

        let soroban_op = StellarOperation::token_transfer(
            StellarToken::Soroban {
                contract: contract.clone(),
            },
            to.clone(),
            5_000,
        );

        // Single-op Soroban succeeds and round-trips
        let single_params = StellarTransactionParameters::new_single(
            from.clone(),
            soroban_op.clone(),
            100_000,
            10,
            StellarMemo::None,
            0,
        )
        .unwrap();
        let mut tx = StellarTransaction::new(&single_params).unwrap();
        let signed = tx.sign(dummy_sig(), 0).unwrap();
        let decoded = StellarTransaction::from_bytes(&signed).unwrap();
        assert_eq!(decoded.params, single_params);

        // Multi-op batch containing Soroban is rejected per Stellar CAP-0046
        let multi = StellarTransactionParameters::new_batch(
            from,
            vec![soroban_op, StellarOperation::payment(to, 10_000)],
            200_000,
            10,
            StellarMemo::None,
            0,
        );
        assert!(multi.is_err());
    }

    #[test]
    fn test_adversarial_mutations_invalid_envelopes_and_batch_errors() {
        let from = StellarAddress(ADDR_ALICE.to_string());
        let to = StellarAddress(ADDR_BOB.to_string());
        let issuer = StellarAddress(ADDR_ISSUER_USDC.to_string());

        // Single-op unsigned TransactionEnvelope round-trip preserves legacy fields and operations
        let single_params = StellarTransactionParameters::new_single(
            from.clone(),
            StellarOperation::classic_payment("A", issuer.clone(), to.clone(), 12_345),
            100,
            5,
            StellarMemo::None,
            0,
        )
        .unwrap();
        let single_tx = StellarTransaction::new(&single_params).unwrap();
        let unsigned_env = single_tx.to_unsigned_envelope_bytes().unwrap();
        let decoded_unsigned = StellarTransaction::from_bytes(&unsigned_env).unwrap();
        assert_eq!(decoded_unsigned.signatures, None);
        assert_eq!(decoded_unsigned.params, single_params);
        assert_eq!(
            decoded_unsigned.params.token,
            Some(StellarToken::Classic {
                asset_code: "A".to_string(),
                issuer: issuer.clone(),
            })
        );
        assert_eq!(decoded_unsigned.params.to, to);
        assert_eq!(decoded_unsigned.params.amount, 12_345);

        // Batch fails if any operation in the middle has an invalid address or amount
        assert!(StellarTransactionParameters::new_batch(
            from.clone(),
            vec![
                StellarOperation::payment(to.clone(), 1_000),
                StellarOperation::payment(StellarAddress("INVALID_ADDR".to_string()), 2_000),
            ],
            200,
            1,
            StellarMemo::None,
            0,
        )
        .is_err());
        assert!(StellarTransactionParameters::new_batch(
            from.clone(),
            vec![
                StellarOperation::payment(to.clone(), 1_000),
                StellarOperation::classic_payment(
                    "AQUA1",
                    StellarAddress("INVALID_ISSUER".to_string()),
                    to.clone(),
                    2_000,
                ),
            ],
            200,
            1,
            StellarMemo::None,
            0,
        )
        .is_err());

        // Post-construction mutation is caught by to_bytes/to_transaction_id/sign without
        // mutating signatures on error
        let mut mutated = StellarTransaction::new(&single_params).unwrap();
        mutated.params.operations = Some(vec![]);
        assert!(mutated.to_bytes().is_err());
        assert!(mutated.to_transaction_id().is_err());
        assert!(mutated.sign(dummy_sig(), 0).is_err());
        assert_eq!(mutated.signatures, None);

        // Signature payload with unknown network_id hash is rejected
        let raw_tx = single_params.build_tx().unwrap();
        let bad_payload = TransactionSignaturePayload {
            network_id: Hash([0xFF; 32]),
            tagged_transaction: TransactionSignaturePayloadTaggedTransaction::Tx(raw_tx.clone()),
        };
        let bad_payload_bytes = bad_payload.to_xdr(Limits::none()).unwrap();
        assert!(StellarTransaction::from_bytes(&bad_payload_bytes).is_err());

        // Decoded envelope with malformed negative payment amount is rejected
        let bad_amount_env = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: Tx {
                source_account: from.to_muxed_account().unwrap(),
                fee: 100,
                seq_num: SequenceNumber(2),
                cond: Preconditions::None,
                memo: Memo::None,
                operations: vec![Operation {
                    source_account: None,
                    body: OperationBody::Payment(PaymentOp {
                        destination: to.to_muxed_account().unwrap(),
                        asset: Asset::Native,
                        amount: -5,
                    }),
                }]
                .try_into()
                .unwrap(),
                ext: TransactionExt::V0,
            },
            signatures: VecM::default(),
        });
        assert!(
            StellarTransaction::from_bytes(&bad_amount_env.to_xdr(Limits::none()).unwrap())
                .is_err()
        );

        // TxV0 envelope is rejected cleanly as unsupported
        let v0_env = TransactionEnvelope::TxV0(stellar_xdr::TransactionV0Envelope {
            tx: stellar_xdr::TransactionV0 {
                source_account_ed25519: stellar_xdr::Uint256(from.to_array().unwrap()),
                fee: 100,
                seq_num: SequenceNumber(2),
                time_bounds: None,
                memo: Memo::None,
                operations: raw_tx.operations,
                ext: stellar_xdr::TransactionV0Ext::V0,
            },
            signatures: VecM::default(),
        });
        assert!(StellarTransaction::from_bytes(&v0_env.to_xdr(Limits::none()).unwrap()).is_err());
    }

    #[test]
    fn test_decode_rejects_per_op_source_account_fee_zero_and_multi_op_soroban() {
        let from = StellarAddress(ADDR_ALICE.to_string());
        let to = StellarAddress(ADDR_BOB.to_string());
        let charlie = StellarAddress(ADDR_CHARLIE.to_string());
        let pay_body = StellarOperation::payment(to.clone(), 1_000)
            .to_operation_body(&from)
            .unwrap();

        let wrap_v1 = |tx: Tx| -> Vec<u8> {
            TransactionEnvelope::Tx(TransactionV1Envelope {
                tx,
                signatures: VecM::default(),
            })
            .to_xdr(Limits::none())
            .unwrap()
        };

        // 1. Per-operation source_account override rejected (single-op & multi-op)
        let per_op_src_tx = Tx {
            source_account: from.to_muxed_account().unwrap(),
            fee: 200,
            seq_num: SequenceNumber(2),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![
                Operation {
                    source_account: None,
                    body: pay_body.clone(),
                },
                Operation {
                    source_account: Some(charlie.to_muxed_account().unwrap()),
                    body: pay_body.clone(),
                },
            ]
            .try_into()
            .unwrap(),
            ext: TransactionExt::V0,
        };
        let err = StellarTransaction::from_bytes(&wrap_v1(per_op_src_tx.clone())).unwrap_err();
        assert!(err.to_string().contains("source_account"));

        // Also rejected when wrapped in TransactionSignaturePayload
        let per_op_payload = TransactionSignaturePayload {
            network_id: Hash(sha256(MAINNET_NETWORK_ID.as_bytes())),
            tagged_transaction: TransactionSignaturePayloadTaggedTransaction::Tx(per_op_src_tx),
        }
        .to_xdr(Limits::none())
        .unwrap();
        assert!(StellarTransaction::from_bytes(&per_op_payload).is_err());

        // 2. fee == 0 rejected on decode
        let zero_fee_tx = Tx {
            source_account: from.to_muxed_account().unwrap(),
            fee: 0,
            seq_num: SequenceNumber(2),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![Operation {
                source_account: None,
                body: pay_body.clone(),
            }]
            .try_into()
            .unwrap(),
            ext: TransactionExt::V0,
        };
        let err = StellarTransaction::from_bytes(&wrap_v1(zero_fee_tx.clone())).unwrap_err();
        assert!(err.to_string().contains("fee"));

        let zero_fee_payload = TransactionSignaturePayload {
            network_id: Hash(sha256(MAINNET_NETWORK_ID.as_bytes())),
            tagged_transaction: TransactionSignaturePayloadTaggedTransaction::Tx(zero_fee_tx),
        }
        .to_xdr(Limits::none())
        .unwrap();
        assert!(StellarTransaction::from_bytes(&zero_fee_payload).is_err());

        // 3. Multi-op Soroban rejected on decode (CAP-0046 parity)
        let contract = ContractId(Hash([0x22; 32])).to_string();
        let soroban_body =
            StellarOperation::token_transfer(StellarToken::Soroban { contract }, to, 5_000)
                .to_operation_body(&from)
                .unwrap();
        let multi_soroban_tx = Tx {
            source_account: from.to_muxed_account().unwrap(),
            fee: 200,
            seq_num: SequenceNumber(2),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![
                Operation {
                    source_account: None,
                    body: soroban_body,
                },
                Operation {
                    source_account: None,
                    body: pay_body,
                },
            ]
            .try_into()
            .unwrap(),
            ext: TransactionExt::V0,
        };
        let err = StellarTransaction::from_bytes(&wrap_v1(multi_soroban_tx)).unwrap_err();
        assert!(err.to_string().contains("Soroban"));
    }

    #[test]
    fn test_decode_rejects_invalid_and_non_canonical_asset_codes() {
        let from = StellarAddress(ADDR_ALICE.to_string());
        let to = StellarAddress(ADDR_BOB.to_string());
        let issuer = StellarAddress(ADDR_ISSUER_USDC.to_string())
            .to_account_id()
            .unwrap();

        let wrap_body = |body: OperationBody| -> Vec<u8> {
            TransactionEnvelope::Tx(TransactionV1Envelope {
                tx: Tx {
                    source_account: from.to_muxed_account().unwrap(),
                    fee: 100,
                    seq_num: SequenceNumber(2),
                    cond: Preconditions::None,
                    memo: Memo::None,
                    operations: vec![Operation {
                        source_account: None,
                        body,
                    }]
                    .try_into()
                    .unwrap(),
                    ext: TransactionExt::V0,
                },
                signatures: VecM::default(),
            })
            .to_xdr(Limits::none())
            .unwrap()
        };

        let invalid_code4: [[u8; 4]; 3] = [
            [0, 0, 0, 0],          // empty
            [b'U', b'S', b'-', 0], // non-alphanumeric
            [b'A', 0, b'B', 0],    // embedded NUL
        ];
        for raw in invalid_code4 {
            let alpha4 = AlphaNum4 {
                asset_code: AssetCode4(raw),
                issuer: issuer.clone(),
            };
            let pay_bytes = wrap_body(OperationBody::Payment(PaymentOp {
                destination: to.to_muxed_account().unwrap(),
                asset: Asset::CreditAlphanum4(alpha4.clone()),
                amount: 100,
            }));
            assert!(StellarTransaction::from_bytes(&pay_bytes).is_err());

            let trust_bytes = wrap_body(OperationBody::ChangeTrust(ChangeTrustOp {
                line: ChangeTrustAsset::CreditAlphanum4(alpha4),
                limit: 100,
            }));
            assert!(StellarTransaction::from_bytes(&trust_bytes).is_err());
        }

        let invalid_code12: [[u8; 12]; 4] = [
            [0; 12],                                             // empty
            [b'U', b'S', b'D', b'C', 0, 0, 0, 0, 0, 0, 0, 0], // non-canonical 4-char in Alphanum12
            [b'A', b'B', b'C', b'D', 0, b'E', 0, 0, 0, 0, 0, 0], // embedded NUL
            *b"BAD_ASSET_12",                                 // non-alphanumeric
        ];
        for raw in invalid_code12 {
            let alpha12 = AlphaNum12 {
                asset_code: AssetCode12(raw),
                issuer: issuer.clone(),
            };
            let pay_bytes = wrap_body(OperationBody::Payment(PaymentOp {
                destination: to.to_muxed_account().unwrap(),
                asset: Asset::CreditAlphanum12(alpha12.clone()),
                amount: 100,
            }));
            assert!(StellarTransaction::from_bytes(&pay_bytes).is_err());

            let trust_bytes = wrap_body(OperationBody::ChangeTrust(ChangeTrustOp {
                line: ChangeTrustAsset::CreditAlphanum12(alpha12),
                limit: 100,
            }));
            assert!(StellarTransaction::from_bytes(&trust_bytes).is_err());
        }
    }

    #[test]
    fn test_decode_rejects_non_64_byte_signatures() {
        let from = StellarAddress(ADDR_ALICE.to_string());
        let to = StellarAddress(ADDR_BOB.to_string());
        let params = StellarTransactionParameters::new_single(
            from.clone(),
            StellarOperation::payment(to, 1_000),
            100,
            1,
            StellarMemo::None,
            0,
        )
        .unwrap();
        let tx = params.build_tx().unwrap();
        let pk = from.to_array().unwrap();
        let mut hint = [0u8; 4];
        hint.copy_from_slice(&pk[28..]);

        for bad_len in [0usize, 1, 32, 63] {
            let env = TransactionEnvelope::Tx(TransactionV1Envelope {
                tx: tx.clone(),
                signatures: vec![DecoratedSignature {
                    hint: SignatureHint(hint),
                    signature: Signature(BytesM::try_from(vec![0xAB; bad_len]).unwrap()),
                }]
                .try_into()
                .unwrap(),
            });
            let bytes = env.to_xdr(Limits::none()).unwrap();
            let err = StellarTransaction::from_bytes(&bytes).unwrap_err();
            assert!(err.to_string().contains("Invalid signature length"));
        }

        // Also reject when 1st signature is 64 bytes and 2nd is malformed
        let multi_sig_env = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: vec![
                DecoratedSignature {
                    hint: SignatureHint(hint),
                    signature: Signature(BytesM::try_from(dummy_sig()).unwrap()),
                },
                DecoratedSignature {
                    hint: SignatureHint(hint),
                    signature: Signature(BytesM::try_from(vec![0xCD; 32]).unwrap()),
                },
            ]
            .try_into()
            .unwrap(),
        });
        assert!(
            StellarTransaction::from_bytes(&multi_sig_env.to_xdr(Limits::none()).unwrap()).is_err()
        );
    }

    fn ephemeral_testnet_keypair(domain: &[u8]) -> (SigningKey, StellarAddress) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock before unix epoch")
            .as_nanos();
        let mut material = Vec::with_capacity(domain.len() + 20);
        material.extend_from_slice(domain);
        material.extend_from_slice(&nanos.to_le_bytes());
        material.extend_from_slice(&std::process::id().to_le_bytes());
        let seed = sha256(&material);
        let signing_key = SigningKey::from_bytes(&seed);
        let addr = StellarAddress::from_array(*signing_key.verifying_key().as_bytes())
            .expect("valid ed25519 public key");
        (signing_key, addr)
    }

    fn curl_get(url: &str) -> Result<String, String> {
        let output = std::process::Command::new("curl")
            .args(["-sS", "--max-time", "30", url])
            .output()
            .map_err(|e| format!("failed to execute curl GET {}: {}", url, e))?;
        if !output.status.success() {
            return Err(format!(
                "curl GET {} exited with {}: {}",
                url,
                output.status,
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        String::from_utf8(output.stdout)
            .map_err(|e| format!("non-UTF8 response from GET {}: {}", url, e))
    }

    fn curl_post_horizon_tx(horizon_url: &str, tx_base64: &str) -> Result<String, String> {
        let endpoint = format!("{}/transactions", horizon_url);
        let form_field = format!("tx={}", tx_base64);
        let output = std::process::Command::new("curl")
            .args([
                "-sS",
                "--max-time",
                "30",
                "-X",
                "POST",
                "--data-urlencode",
                &form_field,
                &endpoint,
            ])
            .output()
            .map_err(|e| format!("failed to execute curl POST {}: {}", endpoint, e))?;
        if !output.status.success() {
            return Err(format!(
                "curl POST {} exited with {}: {}",
                endpoint,
                output.status,
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        String::from_utf8(output.stdout)
            .map_err(|e| format!("non-UTF8 response from POST {}: {}", endpoint, e))
    }

    fn json_top_level_value<'a>(json: &'a str, key: &str) -> Option<&'a str> {
        let bytes = json.as_bytes();
        let mut i = 0;
        let mut depth = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'{' | b'[' => {
                    depth += 1;
                    i += 1;
                }
                b'}' | b']' => {
                    depth = depth.saturating_sub(1);
                    i += 1;
                }
                b'"' => {
                    let start = i + 1;
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == b'\\' {
                            i += 2;
                            continue;
                        }
                        if bytes[i] == b'"' {
                            break;
                        }
                        i += 1;
                    }
                    if i >= bytes.len() {
                        return None;
                    }
                    let token = &json[start..i];
                    i += 1;
                    if depth == 1 && token == key {
                        let mut j = i;
                        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        if j < bytes.len() && bytes[j] == b':' {
                            j += 1;
                            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                                j += 1;
                            }
                            return Some(&json[j..]);
                        }
                    }
                }
                _ => {
                    i += 1;
                }
            }
        }
        None
    }

    fn json_get_string<'a>(json: &'a str, key: &str) -> Option<&'a str> {
        let rest = json_top_level_value(json, key)?;
        let bytes = rest.as_bytes();
        if bytes.first().copied() != Some(b'"') {
            return None;
        }
        let mut i = 1;
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                return Some(&rest[1..i]);
            }
            i += 1;
        }
        None
    }

    fn json_get_bool(json: &str, key: &str) -> Option<bool> {
        let rest = json_top_level_value(json, key)?;
        let is_delim = |b: u8| matches!(b, b',' | b'}' | b']' | b' ' | b'\n' | b'\r' | b'\t');
        if let Some(after) = rest.strip_prefix("true") {
            if after.as_bytes().first().is_none_or(|&b| is_delim(b)) {
                return Some(true);
            }
        }
        if let Some(after) = rest.strip_prefix("false") {
            if after.as_bytes().first().is_none_or(|&b| is_delim(b)) {
                return Some(false);
            }
        }
        None
    }

    fn json_get_u64(json: &str, key: &str) -> Option<u64> {
        let rest = json_top_level_value(json, key)?;
        let digits_len = rest
            .as_bytes()
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits_len == 0 {
            return None;
        }
        rest[..digits_len].parse().ok()
    }

    fn json_get_array_objects<'a>(json: &'a str, key: &str) -> Option<Vec<&'a str>> {
        let rest = json_top_level_value(json, key)?;
        let bytes = rest.as_bytes();
        if bytes.first().copied() != Some(b'[') {
            return None;
        }
        let mut objects = Vec::new();
        let mut i = 0;
        let mut arr_depth = 0usize;
        let mut obj_start: Option<usize> = None;
        while i < bytes.len() {
            match bytes[i] {
                b'"' => {
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == b'\\' {
                            i += 2;
                            continue;
                        }
                        if bytes[i] == b'"' {
                            break;
                        }
                        i += 1;
                    }
                    i += 1;
                }
                b'[' => {
                    arr_depth += 1;
                    i += 1;
                }
                b'{' => {
                    if arr_depth == 1 {
                        obj_start = Some(i);
                    }
                    arr_depth += 1;
                    i += 1;
                }
                b'}' => {
                    arr_depth = arr_depth.saturating_sub(1);
                    if arr_depth == 1 {
                        if let Some(start) = obj_start.take() {
                            objects.push(&rest[start..=i]);
                        }
                    }
                    i += 1;
                }
                b']' => {
                    arr_depth = arr_depth.saturating_sub(1);
                    if arr_depth == 0 {
                        return Some(objects);
                    }
                    i += 1;
                }
                _ => {
                    i += 1;
                }
            }
        }
        None
    }

    fn find_horizon_balance<'a>(
        account_json: &'a str,
        asset_type: &str,
        asset_code: Option<&str>,
        asset_issuer: Option<&str>,
    ) -> Option<&'a str> {
        let balances = json_get_array_objects(account_json, "balances")?;
        for bal in balances {
            if json_get_string(bal, "asset_type") != Some(asset_type) {
                continue;
            }
            if let Some(code) = asset_code {
                if json_get_string(bal, "asset_code") != Some(code) {
                    continue;
                }
            }
            if let Some(issuer) = asset_issuer {
                if json_get_string(bal, "asset_issuer") != Some(issuer) {
                    continue;
                }
            }
            return json_get_string(bal, "balance");
        }
        None
    }

    fn fetch_horizon_account_until<F>(
        horizon_url: &str,
        addr: &StellarAddress,
        description: &str,
        predicate: F,
    ) -> (String, i64)
    where
        F: Fn(&str, i64) -> bool,
    {
        let url = format!("{}/accounts/{}", horizon_url, addr);
        let mut last_body = String::new();
        for attempt in 1..=20 {
            match curl_get(&url) {
                Ok(body) => {
                    if let Some(seq_str) = json_get_string(&body, "sequence") {
                        if let Ok(seq) = seq_str.parse::<i64>() {
                            if predicate(&body, seq) {
                                return (body, seq);
                            }
                        }
                    }
                    last_body = body;
                }
                Err(err) => {
                    last_body = err;
                }
            }
            if attempt < 20 {
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }
        panic!(
            "timed out waiting for Horizon account {} ({}); last response: {}",
            addr, description, last_body
        );
    }

    fn fund_testnet_account_via_friendbot(horizon_url: &str, addr: &StellarAddress) -> i64 {
        let friendbot_url = format!("https://friendbot.stellar.org/?addr={}", addr);
        let mut last_resp = String::new();
        let mut funded = false;
        for attempt in 1..=3 {
            match curl_get(&friendbot_url) {
                Ok(resp) => {
                    if json_get_bool(&resp, "successful") == Some(true)
                        || resp.contains("createAccountAlreadyExist")
                    {
                        funded = true;
                        break;
                    }
                    last_resp = resp;
                }
                Err(err) => {
                    last_resp = err;
                }
            }
            if attempt < 3 {
                std::thread::sleep(std::time::Duration::from_secs(2));
            }
        }
        assert!(
            funded,
            "Friendbot funding failed for {}: {}",
            addr, last_resp
        );
        let (_body, seq) =
            fetch_horizon_account_until(horizon_url, addr, "initial Friendbot funding", |_, _| {
                true
            });
        seq
    }

    #[test]
    #[ignore]
    fn test_live_testnet_multi_op_batch_transfer() {
        const HORIZON_TESTNET: &str = "https://horizon-testnet.stellar.org";

        // Generate 3 fresh ephemeral Ed25519 keypairs (never log seeds or private keys).
        let (sender_key, sender) = ephemeral_testnet_keypair(b"anychain-stellar-testnet-sender");
        let (issuer_key, issuer) = ephemeral_testnet_keypair(b"anychain-stellar-testnet-issuer");
        let (_recipient_key, new_recipient) =
            ephemeral_testnet_keypair(b"anychain-stellar-testnet-new-recipient");

        println!("sender:        {}", sender);
        println!("issuer:        {}", issuer);
        println!("new_recipient: {}", new_recipient);

        // Fund sender and issuer via Friendbot; keep new_recipient unactivated.
        let sender_seq = fund_testnet_account_via_friendbot(HORIZON_TESTNET, &sender);
        let issuer_seq_initial = fund_testnet_account_via_friendbot(HORIZON_TESTNET, &issuer);
        println!(
            "funded accounts: sender_seq={}, issuer_seq_initial={}",
            sender_seq, issuer_seq_initial
        );

        // Step A: Batch Tx 1 — 3-op mixed atomic batch from sender (network_id = 1).
        let ops_batch_1 = vec![
            StellarOperation::payment(issuer.clone(), 15_000_000),
            StellarOperation::create_account(new_recipient.clone(), 20_000_000),
            StellarOperation::change_trust("TEST", issuer.clone(), 1_000_000_000),
        ];
        let params_1 = StellarTransactionParameters::new_batch(
            sender.clone(),
            ops_batch_1.clone(),
            300_000,
            sender_seq,
            StellarMemo::Text("anychain-batch-1".into()),
            1,
        )
        .expect("valid batch 1 parameters");

        let mut tx_1 = StellarTransaction::new(&params_1).expect("build batch 1 tx");
        let tx_1_id = tx_1.to_transaction_id().expect("batch 1 txid");
        let tx_1_expected_hash = hex::encode(&tx_1_id.txid);
        let sig_1: Ed25519Signature = sender_key.sign(&tx_1_id.txid);
        let signed_1 = tx_1
            .sign(sig_1.to_bytes().to_vec(), 0)
            .expect("sign batch 1 tx");
        let tx_1_b64 = STANDARD.encode(&signed_1);

        let decoded_1 = StellarTransaction::from_str(&tx_1_b64).expect("roundtrip batch 1");
        assert!(decoded_1.params.is_batch());
        assert_eq!(decoded_1.params.operations().unwrap().len(), 3);
        assert_eq!(decoded_1.params.operations().unwrap(), ops_batch_1);
        assert_eq!(decoded_1.to_bytes().unwrap(), signed_1);

        let resp_1 =
            curl_post_horizon_tx(HORIZON_TESTNET, &tx_1_b64).expect("POST batch 1 to Horizon");
        assert_eq!(
            json_get_bool(&resp_1, "successful"),
            Some(true),
            "Batch Tx 1 was not successful on Horizon: {}",
            resp_1
        );
        assert_eq!(
            json_get_u64(&resp_1, "operation_count"),
            Some(3),
            "Batch Tx 1 unexpected operation_count: {}",
            resp_1
        );
        let tx_1_hash = json_get_string(&resp_1, "hash")
            .expect("Batch Tx 1 hash missing in Horizon response")
            .to_string();
        let tx_1_ledger =
            json_get_u64(&resp_1, "ledger").expect("Batch Tx 1 ledger missing in Horizon response");
        assert_eq!(
            tx_1_hash, tx_1_expected_hash,
            "Batch Tx 1 local txid hash must match Horizon hash"
        );
        println!(
            "Batch Tx 1 confirmed: hash={}, ledger={}, operation_count=3",
            tx_1_hash, tx_1_ledger
        );

        // Step B: Batch Tx 2 — 2-op classic token + native XLM batch from issuer (network_id = 1).
        let (_issuer_body, issuer_seq) =
            fetch_horizon_account_until(HORIZON_TESTNET, &issuer, "issuer sequence", |_, seq| {
                seq >= issuer_seq_initial
            });
        let ops_batch_2 = vec![
            StellarOperation::classic_payment(
                "TEST".to_string(),
                issuer.clone(),
                sender.clone(),
                50_000_000,
            ),
            StellarOperation::payment(new_recipient.clone(), 10_000_000),
        ];
        let params_2 = StellarTransactionParameters::new_batch(
            issuer.clone(),
            ops_batch_2.clone(),
            200_000,
            issuer_seq,
            StellarMemo::Text("anychain-batch-2".into()),
            1,
        )
        .expect("valid batch 2 parameters");

        let mut tx_2 = StellarTransaction::new(&params_2).expect("build batch 2 tx");
        let tx_2_id = tx_2.to_transaction_id().expect("batch 2 txid");
        let tx_2_expected_hash = hex::encode(&tx_2_id.txid);
        let sig_2: Ed25519Signature = issuer_key.sign(&tx_2_id.txid);
        let signed_2 = tx_2
            .sign(sig_2.to_bytes().to_vec(), 0)
            .expect("sign batch 2 tx");
        let tx_2_b64 = STANDARD.encode(&signed_2);

        let decoded_2 = StellarTransaction::from_str(&tx_2_b64).expect("roundtrip batch 2");
        assert!(decoded_2.params.is_batch());
        assert_eq!(decoded_2.params.operations().unwrap().len(), 2);
        assert_eq!(decoded_2.params.operations().unwrap(), ops_batch_2);
        assert_eq!(decoded_2.to_bytes().unwrap(), signed_2);

        let resp_2 =
            curl_post_horizon_tx(HORIZON_TESTNET, &tx_2_b64).expect("POST batch 2 to Horizon");
        assert_eq!(
            json_get_bool(&resp_2, "successful"),
            Some(true),
            "Batch Tx 2 was not successful on Horizon: {}",
            resp_2
        );
        assert_eq!(
            json_get_u64(&resp_2, "operation_count"),
            Some(2),
            "Batch Tx 2 unexpected operation_count: {}",
            resp_2
        );
        let tx_2_hash = json_get_string(&resp_2, "hash")
            .expect("Batch Tx 2 hash missing in Horizon response")
            .to_string();
        let tx_2_ledger =
            json_get_u64(&resp_2, "ledger").expect("Batch Tx 2 ledger missing in Horizon response");
        assert_eq!(
            tx_2_hash, tx_2_expected_hash,
            "Batch Tx 2 local txid hash must match Horizon hash"
        );
        println!(
            "Batch Tx 2 confirmed: hash={}, ledger={}, operation_count=2",
            tx_2_hash, tx_2_ledger
        );

        // Step C: Post-state verification on Horizon Testnet.
        let expected_sender_seq = sender_seq + 1;
        let (sender_final_body, sender_final_seq) = fetch_horizon_account_until(
            HORIZON_TESTNET,
            &sender,
            "sender post-batch sequence and 5.0 TEST balance",
            |body, seq| {
                seq == expected_sender_seq
                    && find_horizon_balance(
                        body,
                        "credit_alphanum4",
                        Some("TEST"),
                        Some(issuer.0.as_str()),
                    ) == Some("5.0000000")
            },
        );
        assert_eq!(sender_final_seq, expected_sender_seq);
        let sender_test_balance = find_horizon_balance(
            &sender_final_body,
            "credit_alphanum4",
            Some("TEST"),
            Some(issuer.0.as_str()),
        );
        let sender_native_balance = find_horizon_balance(&sender_final_body, "native", None, None);
        assert_eq!(sender_test_balance, Some("5.0000000"));

        let (recipient_final_body, recipient_final_seq) = fetch_horizon_account_until(
            HORIZON_TESTNET,
            &new_recipient,
            "new_recipient account creation and 3.0 XLM balance",
            |body, _| find_horizon_balance(body, "native", None, None) == Some("3.0000000"),
        );
        let recipient_native_balance =
            find_horizon_balance(&recipient_final_body, "native", None, None);
        assert_eq!(recipient_native_balance, Some("3.0000000"));

        let (issuer_final_body, issuer_final_seq) = fetch_horizon_account_until(
            HORIZON_TESTNET,
            &issuer,
            "issuer post-batch sequence",
            |_, seq| seq == issuer_seq + 1,
        );
        let issuer_native_balance = find_horizon_balance(&issuer_final_body, "native", None, None);

        println!(
            "Verified sender final state: sequence={}, TEST balance={:?}, XLM balance={:?}",
            sender_final_seq, sender_test_balance, sender_native_balance
        );
        println!(
            "Verified issuer final state: sequence={}, XLM balance={:?}",
            issuer_final_seq, issuer_native_balance
        );
        println!(
            "Verified new_recipient final state: sequence={}, XLM balance={:?}",
            recipient_final_seq, recipient_native_balance
        );
    }

    #[test]
    fn test_from_xdr_rejects_mangled_preconditions_muxed_and_non_transfer_invoke() {
        use stellar_xdr::{
            MuxedAccount, MuxedAccountMed25519, SorobanTransactionData, TimeBounds, TimePoint,
        };

        let from = StellarAddress(ADDR_ALICE.to_string());
        let to = StellarAddress(ADDR_BOB.to_string());
        let pay_body = StellarOperation::payment(to.clone(), 1_000)
            .to_operation_body(&from)
            .unwrap();

        let wrap_v1 = |tx: Tx| -> Vec<u8> {
            TransactionEnvelope::Tx(TransactionV1Envelope {
                tx,
                signatures: VecM::default(),
            })
            .to_xdr(Limits::none())
            .unwrap()
        };

        let make_tx =
            |source_account: MuxedAccount, cond: Preconditions, ext: TransactionExt| -> Tx {
                Tx {
                    source_account,
                    fee: 100,
                    seq_num: SequenceNumber(2),
                    cond,
                    memo: Memo::None,
                    operations: vec![Operation {
                        source_account: None,
                        body: pay_body.clone(),
                    }]
                    .try_into()
                    .unwrap(),
                    ext,
                }
            };

        let base_source = from.to_muxed_account().unwrap();
        let base_tx = make_tx(base_source.clone(), Preconditions::None, TransactionExt::V0);
        assert!(StellarTransaction::from_bytes(&wrap_v1(base_tx)).is_ok());

        // Non-None preconditions are rejected instead of being silently stripped.
        let cond_tx = make_tx(
            base_source.clone(),
            Preconditions::Time(TimeBounds {
                min_time: TimePoint(0),
                max_time: TimePoint(0),
            }),
            TransactionExt::V0,
        );
        let err = StellarTransaction::from_bytes(&wrap_v1(cond_tx)).unwrap_err();
        assert!(err.to_string().contains("preconditions"));

        // Non-V0 transaction extensions are rejected instead of being silently stripped.
        let ext_tx = make_tx(
            base_source.clone(),
            Preconditions::None,
            TransactionExt::V1(SorobanTransactionData::default()),
        );
        let err = StellarTransaction::from_bytes(&wrap_v1(ext_tx)).unwrap_err();
        assert!(err.to_string().contains("extension"));

        // Muxed source accounts are rejected instead of dropping the muxed ID.
        let muxed_tx = make_tx(
            MuxedAccount::MuxedEd25519(MuxedAccountMed25519 {
                id: 42,
                ed25519: stellar_xdr::Uint256(from.to_array().unwrap()),
            }),
            Preconditions::None,
            TransactionExt::V0,
        );
        let err = StellarTransaction::from_bytes(&wrap_v1(muxed_tx)).unwrap_err();
        assert!(err.to_string().to_lowercase().contains("muxed"));

        // Muxed payment destinations are rejected instead of dropping the muxed ID.
        let muxed_dest_body = OperationBody::Payment(PaymentOp {
            destination: MuxedAccount::MuxedEd25519(MuxedAccountMed25519 {
                id: 99,
                ed25519: stellar_xdr::Uint256(to.to_array().unwrap()),
            }),
            asset: Asset::Native,
            amount: 1_000,
        });
        let wrap_body = |body: OperationBody| -> Vec<u8> {
            TransactionEnvelope::Tx(TransactionV1Envelope {
                tx: Tx {
                    source_account: base_source.clone(),
                    fee: 100,
                    seq_num: SequenceNumber(2),
                    cond: Preconditions::None,
                    memo: Memo::None,
                    operations: vec![Operation {
                        source_account: None,
                        body,
                    }]
                    .try_into()
                    .unwrap(),
                    ext: TransactionExt::V0,
                },
                signatures: VecM::default(),
            })
            .to_xdr(Limits::none())
            .unwrap()
        };
        let err = StellarTransaction::from_bytes(&wrap_body(muxed_dest_body)).unwrap_err();
        assert!(err.to_string().to_lowercase().contains("muxed"));

        // Non-transfer contract calls (e.g. approve) are rejected, not decoded as transfer.
        let contract = ScAddress::Contract(ContractId(Hash([0x33; 32])));
        let make_invoke = |function_name: &str, args: Vec<ScVal>| -> OperationBody {
            OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                host_function: HostFunction::InvokeContract(InvokeContractArgs {
                    contract_address: contract.clone(),
                    function_name: ScSymbol(StringM::try_from(function_name).unwrap()),
                    args: args.try_into().unwrap(),
                }),
                auth: VecM::default(),
            })
        };
        let from_sc = ScVal::Address(ScAddress::Account(from.to_account_id().unwrap()));
        let to_sc = ScVal::Address(ScAddress::Account(to.to_account_id().unwrap()));

        let approve_body = make_invoke(
            "approve",
            vec![from_sc.clone(), to_sc.clone(), ScVal::I64(100)],
        );
        let err = StellarOperation::from_operation_body(&approve_body).unwrap_err();
        assert!(err.to_string().contains("transfer"));

        // `transfer` with an unexpected argument count is rejected.
        let wrong_arity_body = make_invoke("transfer", vec![from_sc.clone(), to_sc.clone()]);
        let err = StellarOperation::from_operation_body(&wrong_arity_body).unwrap_err();
        assert!(err.to_string().contains("3 arguments"));

        // Valid Soroban transfer still decodes correctly.
        let transfer_body = make_invoke("transfer", vec![from_sc, to_sc, ScVal::I64(100)]);
        let op = StellarOperation::from_operation_body(&transfer_body).unwrap();
        assert_eq!(
            op,
            StellarOperation::TokenTransfer {
                token: StellarToken::Soroban {
                    contract: ContractId(Hash([0x33; 32])).to_string(),
                },
                to: to.clone(),
                amount: 100,
            }
        );
    }
}
