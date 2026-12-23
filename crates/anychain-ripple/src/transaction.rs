use std::cmp::{Ord, Ordering};
use std::{fmt, str::FromStr};

use crate::{RippleAddress, RippleFormat, RipplePublicKey};
use anychain_core::{
    crypto::{hash160, sha512},
    hex,
    no_std::io::Read,
    Transaction, TransactionError, TransactionId,
};
use libsecp256k1::Signature;

/// Standard XRPL currency code for RLUSD ("RLUSD" right-padded with zeroes to 20 bytes).
pub const RLUSD_CURRENCY_CODE: [u8; 20] = [
    b'R', b'L', b'U', b'S', b'D', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// Official Ripple RLUSD issuer address on XRPL Mainnet.
pub const RLUSD_MAINNET_ISSUER: &str = "rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De";

/// Official Ripple RLUSD issuer address on XRPL Testnet.
pub const RLUSD_TESTNET_ISSUER: &str = "rQhWct2fv4Vc4KRjRgMrxa8xPN9Zx9iLKV";

/// Default decimal places used for XRPL issued currencies (e.g., RLUSD) when decoding from binary.
pub const DEFAULT_TOKEN_DECIMALS: u8 = 6;

/// Minimum number of tickets that can be created in a single `TicketCreate` transaction (XRPL protocol rule).
pub const MIN_TICKET_COUNT: u32 = 1;

/// Maximum number of tickets that can be created in a single `TicketCreate` transaction (XRPL protocol rule).
pub const MAX_TICKET_COUNT: u32 = 250;

/// Common XRPL TrustSet transaction flags.
pub mod trust_set_flags {
    /// Authorize the other party to hold currency issued by this account.
    pub const TF_SET_AUTH: u32 = 0x0001_0000;
    /// Enable No Ripple on this trust line.
    pub const TF_SET_NO_RIPPLE: u32 = 0x0002_0000;
    /// Disable No Ripple on this trust line.
    pub const TF_CLEAR_NO_RIPPLE: u32 = 0x0004_0000;
    /// Freeze the trust line.
    pub const TF_SET_FREEZE: u32 = 0x0010_0000;
    /// Unfreeze the trust line.
    pub const TF_CLEAR_FREEZE: u32 = 0x0020_0000;
}

/// Encodes an XRPL currency string into its 20-byte (160-bit) representation:
/// - 3-character standard currency codes (e.g., `"USD"`) are placed at bytes 12..15.
/// - 4..=20-character non-standard ASCII currency codes (e.g., `"RLUSD"`) are right-padded with `0x00`.
/// - 40-character hex strings are decoded directly into 20 bytes.
pub fn encode_currency_code(code: &str) -> Result<[u8; 20], TransactionError> {
    if code.len() == 3 {
        if code == "XRP" {
            return Err(TransactionError::Message(
                "XRP is not a valid issued currency code".to_string(),
            ));
        }
        if !code.is_ascii() {
            return Err(TransactionError::Message(
                "Currency code must be ASCII".to_string(),
            ));
        }
        let mut bytes = [0u8; 20];
        bytes[12..15].copy_from_slice(code.as_bytes());
        Ok(bytes)
    } else if code.len() == 40 && code.chars().all(|c| c.is_ascii_hexdigit()) {
        let decoded = hex::decode(code)?;
        let mut bytes = [0u8; 20];
        bytes.copy_from_slice(&decoded);
        if bytes[0] == 0x00 {
            return Err(TransactionError::Message(
                "Non-standard 160-bit currency code cannot start with 0x00 unless standard 3-char"
                    .to_string(),
            ));
        }
        Ok(bytes)
    } else if (4..=20).contains(&code.len()) && code.is_ascii() {
        let mut bytes = [0u8; 20];
        bytes[..code.len()].copy_from_slice(code.as_bytes());
        if bytes[0] == 0x00 {
            return Err(TransactionError::Message(
                "Non-standard currency code cannot start with 0x00".to_string(),
            ));
        }
        Ok(bytes)
    } else {
        Err(TransactionError::Message(format!(
            "Invalid currency code '{}'",
            code
        )))
    }
}

/// Represents an Issued Currency (IOU) token configuration on the XRP Ledger (e.g., RLUSD).
///
/// Any amount associated with this token is expressed as an integer in its smallest currency unit,
/// such that the on-chain token value is `amount * 10^(-decimals)`.
#[derive(Clone, Debug, Hash, Eq, PartialEq)]
pub struct RippleToken {
    pub currency: [u8; 20],
    pub issuer: [u8; 20],
    pub decimals: u8,
}

impl RippleToken {
    /// Creates a `RippleToken` from a currency code string, 20-byte issuer AccountID, and `decimals`.
    pub fn new(currency: &str, issuer: [u8; 20], decimals: u8) -> Result<Self, TransactionError> {
        let currency_bytes = encode_currency_code(currency)?;
        Ok(Self {
            currency: currency_bytes,
            issuer,
            decimals,
        })
    }

    /// Creates a `RippleToken` from raw 20-byte currency code, 20-byte issuer AccountID, and `decimals`.
    pub fn with_currency_bytes(currency: [u8; 20], issuer: [u8; 20], decimals: u8) -> Self {
        Self {
            currency,
            issuer,
            decimals,
        }
    }

    /// Creates an RLUSD `RippleToken` with the specified issuer AccountID and `decimals`.
    pub fn rlusd(issuer: [u8; 20], decimals: u8) -> Self {
        Self {
            currency: RLUSD_CURRENCY_CODE,
            issuer,
            decimals,
        }
    }

    /// Creates an official Mainnet RLUSD `RippleToken` (`rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De`).
    pub fn rlusd_mainnet(decimals: u8) -> Result<Self, TransactionError> {
        let issuer = RippleAddress::from_str(RLUSD_MAINNET_ISSUER)
            .map_err(|e| TransactionError::Message(format!("Invalid RLUSD mainnet issuer: {}", e)))?
            .to_hash160()
            .map_err(|e| {
                TransactionError::Message(format!("Invalid RLUSD mainnet issuer: {}", e))
            })?;
        Ok(Self::rlusd(issuer, decimals))
    }

    /// Creates an official Testnet RLUSD `RippleToken` (`rQhWct2fv4Vc4KRjRgMrxa8xPN9Zx9iLKV`).
    pub fn rlusd_testnet(decimals: u8) -> Result<Self, TransactionError> {
        let issuer = RippleAddress::from_str(RLUSD_TESTNET_ISSUER)
            .map_err(|e| TransactionError::Message(format!("Invalid RLUSD testnet issuer: {}", e)))?
            .to_hash160()
            .map_err(|e| {
                TransactionError::Message(format!("Invalid RLUSD testnet issuer: {}", e))
            })?;
        Ok(Self::rlusd(issuer, decimals))
    }

    /// Converts an integer amount in smallest currency units (`amount * 10^(-decimals)`) into an `IssuedAmount`.
    pub fn to_issued_amount(&self, amount: u64) -> Result<IssuedAmount, TransactionError> {
        IssuedAmount::from_smallest_unit_with_currency_bytes(
            amount,
            self.decimals,
            self.currency,
            self.issuer,
        )
    }
}

/// Represents a non-XRP Issued Currency (IOU) amount on the XRP Ledger (e.g., RLUSD).
///
/// Value is stored as `mantissa * 10^exponent` where non-zero amounts are normalized such that:
/// - `mantissa` is in `[1_000_000_000_000_000, 9_999_999_999_999_999]` (`10^15..10^16`)
/// - `exponent` is in `[-96, 80]`
#[derive(Clone, Debug, Hash, Eq, PartialEq)]
pub struct IssuedAmount {
    pub is_negative: bool,
    pub mantissa: u64,
    pub exponent: i8,
    pub currency: [u8; 20],
    pub issuer: [u8; 20],
}

impl IssuedAmount {
    pub const MIN_MANTISSA: u64 = 1_000_000_000_000_000;
    pub const MAX_MANTISSA: u64 = 9_999_999_999_999_999;
    pub const MIN_EXPONENT: i8 = -96;
    pub const MAX_EXPONENT: i8 = 80;

    /// Creates and normalizes an `IssuedAmount` from its components (`(-1)^is_negative * mantissa * 10^exponent`).
    pub fn new(
        is_negative: bool,
        mut mantissa: u64,
        mut exponent: i32,
        currency: [u8; 20],
        issuer: [u8; 20],
    ) -> Result<Self, TransactionError> {
        if mantissa == 0 {
            return Ok(Self {
                is_negative: false,
                mantissa: 0,
                exponent: 0,
                currency,
                issuer,
            });
        }

        while mantissa > Self::MAX_MANTISSA {
            if !mantissa.is_multiple_of(10) {
                return Err(TransactionError::Message(
                    "IssuedAmount exceeds 16 significant digits of precision".to_string(),
                ));
            }
            mantissa /= 10;
            exponent += 1;
        }

        while mantissa < Self::MIN_MANTISSA {
            mantissa = mantissa.checked_mul(10).ok_or_else(|| {
                TransactionError::Message("IssuedAmount mantissa overflow".to_string())
            })?;
            exponent -= 1;
        }

        if !(Self::MIN_EXPONENT as i32..=Self::MAX_EXPONENT as i32).contains(&exponent) {
            return Err(TransactionError::Message(format!(
                "IssuedAmount exponent {} out of range [-96, 80]",
                exponent
            )));
        }

        Ok(Self {
            is_negative,
            mantissa,
            exponent: exponent as i8,
            currency,
            issuer,
        })
    }

    /// Creates an `IssuedAmount` from an integer `amount` in smallest currency units (`amount * 10^(-decimals)`).
    pub fn from_smallest_unit(
        amount: u64,
        decimals: u8,
        currency: &str,
        issuer: [u8; 20],
    ) -> Result<Self, TransactionError> {
        let currency_bytes = encode_currency_code(currency)?;
        Self::from_smallest_unit_with_currency_bytes(amount, decimals, currency_bytes, issuer)
    }

    /// Creates an `IssuedAmount` from an integer `amount` in smallest currency units (`amount * 10^(-decimals)`)
    /// with a raw 20-byte currency code and 20-byte issuer AccountID.
    pub fn from_smallest_unit_with_currency_bytes(
        amount: u64,
        decimals: u8,
        currency: [u8; 20],
        issuer: [u8; 20],
    ) -> Result<Self, TransactionError> {
        Self::new(false, amount, -(decimals as i32), currency, issuer)
    }

    /// Parses an integer string in smallest currency units (`value * 10^(-decimals)`) along with a currency code and issuer.
    pub fn from_smallest_unit_str(
        value: &str,
        decimals: u8,
        currency: &str,
        issuer: [u8; 20],
    ) -> Result<Self, TransactionError> {
        let currency_bytes = encode_currency_code(currency)?;
        Self::from_smallest_unit_str_with_currency_bytes(value, decimals, currency_bytes, issuer)
    }

    /// Parses an integer string in smallest currency units (`value * 10^(-decimals)`) with a raw 20-byte currency code.
    pub fn from_smallest_unit_str_with_currency_bytes(
        value: &str,
        decimals: u8,
        currency: [u8; 20],
        issuer: [u8; 20],
    ) -> Result<Self, TransactionError> {
        let s = value.trim();
        if s.is_empty() {
            return Err(TransactionError::Message(
                "Empty issued amount value".to_string(),
            ));
        }

        let (is_negative, s) = if let Some(rest) = s.strip_prefix('-') {
            (true, rest)
        } else if let Some(rest) = s.strip_prefix('+') {
            (false, rest)
        } else {
            (false, s)
        };

        if s.is_empty() || !s.chars().all(|c| c.is_ascii_digit()) {
            return Err(TransactionError::Message(format!(
                "Invalid smallest-unit integer amount '{}'",
                value
            )));
        }

        let trimmed_leading = s.trim_start_matches('0');
        if trimmed_leading.is_empty() {
            return Self::new(false, 0, 0, currency, issuer);
        }

        let trailing_zeros = trimmed_leading.len() - trimmed_leading.trim_end_matches('0').len();
        let sig_digits = trimmed_leading.trim_end_matches('0');

        let mantissa = sig_digits.parse::<u64>().map_err(|_| {
            TransactionError::Message(format!("Significant digits overflow in amount '{}'", value))
        })?;

        let exponent = -(decimals as i32) + (trailing_zeros as i32);
        Self::new(is_negative, mantissa, exponent, currency, issuer)
    }

    /// Creates an RLUSD `IssuedAmount` from an integer `amount` in smallest currency units (`amount * 10^(-decimals)`).
    pub fn rlusd(amount: u64, decimals: u8, issuer: [u8; 20]) -> Result<Self, TransactionError> {
        Self::from_smallest_unit_with_currency_bytes(amount, decimals, RLUSD_CURRENCY_CODE, issuer)
    }

    /// Creates an official Mainnet RLUSD `IssuedAmount` (`rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De`) from smallest units.
    pub fn rlusd_mainnet(amount: u64, decimals: u8) -> Result<Self, TransactionError> {
        let token = RippleToken::rlusd_mainnet(decimals)?;
        token.to_issued_amount(amount)
    }

    /// Creates an official Testnet RLUSD `IssuedAmount` (`rQhWct2fv4Vc4KRjRgMrxa8xPN9Zx9iLKV`) from smallest units.
    pub fn rlusd_testnet(amount: u64, decimals: u8) -> Result<Self, TransactionError> {
        let token = RippleToken::rlusd_testnet(decimals)?;
        token.to_issued_amount(amount)
    }

    /// Converts this `IssuedAmount` into an integer amount in smallest units for a given `decimals` (`value * 10^decimals`).
    pub fn to_smallest_unit(&self, decimals: u8) -> Result<u64, TransactionError> {
        if self.is_negative {
            return Err(TransactionError::Message(
                "Negative issued amount cannot be converted to u64 smallest unit".to_string(),
            ));
        }
        if self.mantissa == 0 {
            return Ok(0);
        }

        let shift = (self.exponent as i32) + (decimals as i32);
        let mut val = self.mantissa;

        if shift > 0 {
            for _ in 0..shift {
                val = val.checked_mul(10).ok_or_else(|| {
                    TransactionError::Message(
                        "IssuedAmount overflow when converting to smallest unit".to_string(),
                    )
                })?;
            }
        } else if shift < 0 {
            for _ in 0..(-shift) {
                if !val.is_multiple_of(10) {
                    return Err(TransactionError::Message(format!(
                        "IssuedAmount precision exceeds {} decimals",
                        decimals
                    )));
                }
                val /= 10;
            }
        }

        Ok(val)
    }

    /// Converts this `IssuedAmount` into a `(RippleToken, u64)` pair using `default_decimals` if possible,
    /// or falling back to the minimal decimals required to preserve exact integer smallest units.
    pub fn to_token_and_amount(
        &self,
        default_decimals: u8,
    ) -> Result<(RippleToken, u64), TransactionError> {
        if let Ok(amount) = self.to_smallest_unit(default_decimals) {
            return Ok((
                RippleToken {
                    currency: self.currency,
                    issuer: self.issuer,
                    decimals: default_decimals,
                },
                amount,
            ));
        }

        if self.is_negative {
            return Err(TransactionError::Message(
                "Negative issued amount cannot be converted to u64".to_string(),
            ));
        }

        let mut sig = self.mantissa;
        let mut exp = self.exponent as i32;
        while sig > 0 && sig.is_multiple_of(10) {
            sig /= 10;
            exp += 1;
        }

        let decimals = if exp < 0 {
            u8::try_from(-exp).map_err(|_| {
                TransactionError::Message(format!(
                    "IssuedAmount exponent {} requires decimals > u8::MAX",
                    self.exponent
                ))
            })?
        } else {
            0u8
        };

        let amount = self.to_smallest_unit(decimals)?;
        Ok((
            RippleToken {
                currency: self.currency,
                issuer: self.issuer,
                decimals,
            },
            amount,
        ))
    }

    /// Encodes the 64-bit value header (first 8 bytes of the 48-byte XRPL IOU Amount).
    pub fn encode_value_bits(&self) -> u64 {
        if self.mantissa == 0 {
            return 0x8000_0000_0000_0000;
        }
        let mut bits: u64 = 0x8000_0000_0000_0000; // bit 63: not XRP
        if !self.is_negative {
            bits |= 0x4000_0000_0000_0000; // bit 62: positive
        }
        let biased_exp = ((self.exponent as i32) + 97) as u64;
        bits |= (biased_exp & 0xFF) << 54;
        bits |= self.mantissa & 0x003F_FFFF_FFFF_FFFF;
        bits
    }

    /// Decodes an `IssuedAmount` from its 48-byte XRPL binary representation.
    pub fn from_bytes(bytes: &[u8; 48]) -> Result<Self, TransactionError> {
        let mut val_bytes = [0u8; 8];
        val_bytes.copy_from_slice(&bytes[0..8]);
        let raw_val = u64::from_be_bytes(val_bytes);

        if raw_val & 0x8000_0000_0000_0000 == 0 {
            return Err(TransactionError::Message(
                "Expected non-XRP amount bit to be set".to_string(),
            ));
        }

        let mut currency = [0u8; 20];
        currency.copy_from_slice(&bytes[8..28]);

        let mut issuer = [0u8; 20];
        issuer.copy_from_slice(&bytes[28..48]);

        if raw_val == 0x8000_0000_0000_0000 {
            return Ok(Self {
                is_negative: false,
                mantissa: 0,
                exponent: 0,
                currency,
                issuer,
            });
        }

        let is_negative = (raw_val & 0x4000_0000_0000_0000) == 0;
        let biased_exp = ((raw_val >> 54) & 0xFF) as i32;
        let exponent = biased_exp - 97;
        let mantissa = raw_val & 0x003F_FFFF_FFFF_FFFF;

        Self::new(is_negative, mantissa, exponent, currency, issuer)
    }

    /// Serializes this `IssuedAmount` into its 48-byte XRPL binary representation.
    pub fn to_bytes(&self) -> [u8; 48] {
        let mut out = [0u8; 48];
        out[0..8].copy_from_slice(&self.encode_value_bits().to_be_bytes());
        out[8..28].copy_from_slice(&self.currency);
        out[28..48].copy_from_slice(&self.issuer);
        out
    }
}

/// Represents either a native XRP amount (in drops) or an Issued Currency (IOU) token amount (in smallest units).
#[derive(Clone, Debug, Hash, Eq, PartialEq)]
pub enum RippleAmount {
    /// Native XRP amount in drops.
    Xrp(u64),
    /// Issued Currency (IOU) token and its amount in smallest units (`amount * 10^(-decimals)`).
    Issued { token: RippleToken, amount: u64 },
}

/// Supported XRPL transaction types.
#[derive(Clone, Debug, Hash, Eq, PartialEq, Default)]
pub enum RippleTransactionType {
    /// Standard `Payment` transaction (`TransactionType = 0`).
    #[default]
    Payment,
    /// `TicketCreate` transaction (`TransactionType = 10`) to reserve sequence numbers as tickets.
    TicketCreate,
    /// `TrustSet` transaction (`TransactionType = 20`) to create or modify a trust line.
    TrustSet,
}

#[derive(Clone, Debug, Hash, Eq, PartialEq)]
pub struct RippleTransactionParameters {
    pub transaction_type: RippleTransactionType,
    pub destination: [u8; 20],
    pub fee: u32,
    pub sequence: u32,
    pub destination_tag: u32,
    pub amount: u64,
    pub token: Option<RippleToken>,
    pub send_max: Option<RippleAmount>,
    pub flags: Option<u32>,
    pub quality_in: Option<u32>,
    pub quality_out: Option<u32>,
    /// Number of tickets to create (`1..=250`), required for `TicketCreate` transactions.
    pub ticket_count: Option<u32>,
    /// Pre-allocated ticket sequence number (`> 0`) to consume instead of `sequence`.
    /// Per XRPL protocol, `sequence` MUST be `0` when `ticket_sequence` is `Some`.
    pub ticket_sequence: Option<u32>,
    pub memos: Vec<String>,
    pub public_key: [u8; 33],
}

impl RippleTransactionParameters {
    /// Creates parameters for a native XRP `Payment` transaction (`amount` in drops).
    pub fn new_xrp_payment(
        destination: [u8; 20],
        fee: u32,
        sequence: u32,
        destination_tag: u32,
        amount: u64,
        memos: Vec<String>,
        public_key: [u8; 33],
    ) -> Self {
        Self {
            transaction_type: RippleTransactionType::Payment,
            destination,
            fee,
            sequence,
            destination_tag,
            amount,
            token: None,
            send_max: None,
            flags: None,
            quality_in: None,
            quality_out: None,
            ticket_count: None,
            ticket_sequence: None,
            memos,
            public_key,
        }
    }

    /// Creates parameters for an Issued Currency (e.g., RLUSD) `Payment` transaction
    /// (`amount` in smallest units: `amount * 10^(-token.decimals)`).
    pub fn new_issued_payment(
        destination: [u8; 20],
        fee: u32,
        sequence: u32,
        destination_tag: u32,
        (token, amount): (RippleToken, u64),
        memos: Vec<String>,
        public_key: [u8; 33],
    ) -> Self {
        Self {
            transaction_type: RippleTransactionType::Payment,
            destination,
            fee,
            sequence,
            destination_tag,
            amount,
            token: Some(token),
            send_max: None,
            flags: None,
            quality_in: None,
            quality_out: None,
            ticket_count: None,
            ticket_sequence: None,
            memos,
            public_key,
        }
    }

    /// Creates parameters for a `TrustSet` transaction (e.g., establishing an RLUSD trust line,
    /// with `limit_amount` in smallest units: `limit_amount * 10^(-token.decimals)`).
    pub fn new_trust_set(
        fee: u32,
        sequence: u32,
        limit_amount: u64,
        token: RippleToken,
        flags: Option<u32>,
        memos: Vec<String>,
        public_key: [u8; 33],
    ) -> Self {
        Self {
            transaction_type: RippleTransactionType::TrustSet,
            destination: [0u8; 20],
            fee,
            sequence,
            destination_tag: 0,
            amount: limit_amount,
            token: Some(token),
            send_max: None,
            flags,
            quality_in: None,
            quality_out: None,
            ticket_count: None,
            ticket_sequence: None,
            memos,
            public_key,
        }
    }

    /// Creates parameters for a `TicketCreate` transaction (`TransactionType = 10`),
    /// reserving `ticket_count` future sequence numbers (`1..=250`) as Tickets.
    ///
    /// By default this uses the normal account `sequence`. To execute `TicketCreate` using
    /// an existing Ticket instead (permitted by XRPL), chain [`.with_ticket_sequence(ts)`](Self::with_ticket_sequence).
    pub fn new_ticket_create(
        fee: u32,
        sequence: u32,
        ticket_count: u32,
        memos: Vec<String>,
        public_key: [u8; 33],
    ) -> Self {
        Self {
            transaction_type: RippleTransactionType::TicketCreate,
            destination: [0u8; 20],
            fee,
            sequence,
            destination_tag: 0,
            amount: 0,
            token: None,
            send_max: None,
            flags: None,
            quality_in: None,
            quality_out: None,
            ticket_count: Some(ticket_count),
            ticket_sequence: None,
            memos,
            public_key,
        }
    }

    /// Configures this transaction to consume the specified XRPL Ticket (`TicketSequence`)
    /// instead of a standard account `Sequence`.
    ///
    /// Sets `sequence = 0` and `ticket_sequence = Some(ticket_sequence)` as required by the
    /// XRPL protocol specification. `ticket_sequence` must be `> 0` (validated when creating
    /// or serializing a [`RippleTransaction`]).
    pub fn with_ticket_sequence(mut self, ticket_sequence: u32) -> Self {
        self.sequence = 0;
        self.ticket_sequence = Some(ticket_sequence);
        self
    }

    /// Validates XRPL protocol invariants for these transaction parameters.
    pub fn validate(&self) -> Result<(), TransactionError> {
        if let Some(ticket_seq) = self.ticket_sequence {
            if ticket_seq == 0 {
                return Err(TransactionError::Message(
                    "TicketSequence must be greater than 0".to_string(),
                ));
            }
            if self.sequence != 0 {
                return Err(TransactionError::Message(format!(
                    "Sequence must be 0 when TicketSequence ({}) is set, got {}",
                    ticket_seq, self.sequence
                )));
            }
        }

        match self.transaction_type {
            RippleTransactionType::TicketCreate => {
                let count = self.ticket_count.ok_or_else(|| {
                    TransactionError::Message(format!(
                        "TicketCreate transaction requires ticket_count in {}..={}",
                        MIN_TICKET_COUNT, MAX_TICKET_COUNT
                    ))
                })?;
                if !(MIN_TICKET_COUNT..=MAX_TICKET_COUNT).contains(&count) {
                    return Err(TransactionError::Message(format!(
                        "TicketCreate ticket_count must be between {} and {}, got {}",
                        MIN_TICKET_COUNT, MAX_TICKET_COUNT, count
                    )));
                }
            }
            RippleTransactionType::Payment => {
                if self.ticket_count.is_some() {
                    return Err(TransactionError::Message(
                        "ticket_count is only valid for TicketCreate transactions".to_string(),
                    ));
                }
            }
            RippleTransactionType::TrustSet => {
                if self.ticket_count.is_some() {
                    return Err(TransactionError::Message(
                        "ticket_count is only valid for TicketCreate transactions".to_string(),
                    ));
                }
                if self.token.is_none() {
                    return Err(TransactionError::Message(
                        "TrustSet transaction requires a token (LimitAmount)".to_string(),
                    ));
                }
            }
        }

        Ok(())
    }
}

#[derive(Clone, Debug, Hash, Eq, PartialEq)]
pub struct RippleTransaction {
    pub params: RippleTransactionParameters,
    pub signature: Option<Vec<u8>>,
}

impl Transaction for RippleTransaction {
    type Address = RippleAddress;
    type Format = RippleFormat;
    type PublicKey = RipplePublicKey;
    type TransactionParameters = RippleTransactionParameters;
    type TransactionId = RippleTransactionId;

    fn new(parameters: &Self::TransactionParameters) -> Result<Self, TransactionError> {
        parameters.validate()?;
        Ok(Self {
            params: parameters.clone(),
            signature: None,
        })
    }

    fn sign(&mut self, rs: Vec<u8>, _recid: u8) -> Result<Vec<u8>, TransactionError> {
        if rs.len() != 64 {
            return Err(TransactionError::Message(format!(
                "Invalid signature length {}",
                rs.len(),
            )));
        }
        self.params.validate()?;
        self.signature = Some(rs);
        self.to_bytes()
    }

    fn from_bytes(stream: &[u8]) -> Result<Self, TransactionError> {
        // Before we deserialize the stream, we should postfix the
        // stream with a mark of ending for object type
        let mut stream = stream.to_vec();
        stream.extend(serialize_type(SerializedTypeID::Object, 1)?);

        // Deserialize the stream to a SerializedType object, which
        // is then converted to a Ripple Transaction
        let mut slice = stream.as_slice();
        let st = SerializedType::deserialize(&mut slice, SerializedTypeID::Object, 0)?;

        if !slice.is_empty() {
            return Err(TransactionError::Message(format!(
                "Unexpected {} trailing bytes after transaction",
                slice.len()
            )));
        }

        Self::from_st(&st)
    }

    fn to_bytes(&self) -> Result<Vec<u8>, TransactionError> {
        self.to_st()?.serialize()
    }

    fn to_transaction_id(&self) -> Result<Self::TransactionId, TransactionError> {
        match &self.signature {
            // compute the txid of the signed tx
            Some(_) => {
                // prefix the tx stream with "TXN\0"
                let mut stream = vec![b'T', b'X', b'N', 0];
                stream.extend(self.to_bytes()?);
                // we take the first half of the sha512 hash as txid
                let txid = sha512(&stream)[..32].to_vec();
                Ok(RippleTransactionId { txid })
            }
            // compute the raw tx's digest for signing
            None => {
                // preifx the tx stream with "STX\0"
                let mut stream = vec![b'S', b'T', b'X', 0];
                stream.extend(self.to_bytes()?);
                // we take the first half of the sha512 hash as digest for signing
                let digest = sha512(&stream)[..32].to_vec();
                Ok(RippleTransactionId { txid: digest })
            }
        }
    }
}

impl FromStr for RippleTransaction {
    type Err = TransactionError;

    fn from_str(tx: &str) -> Result<Self, Self::Err> {
        Self::from_bytes(&hex::decode(tx)?)
    }
}

impl fmt::Display for RippleTransaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes = self.to_bytes().map_err(|_| fmt::Error)?;
        write!(f, "{}", hex::encode(bytes))
    }
}

impl RippleTransaction {
    fn to_st(&self) -> Result<SerializedType, TransactionError> {
        self.params.validate()?;

        let mut account_id = [0u8; 20];
        account_id.copy_from_slice(&hash160(&self.params.public_key));

        let tx_type_val = match self.params.transaction_type {
            RippleTransactionType::Payment => 0,
            RippleTransactionType::TicketCreate => 10,
            RippleTransactionType::TrustSet => 20,
        };

        let tx_type = SerializedType::Uint16 {
            field_value: 2,
            value: tx_type_val,
        };

        let account = SerializedType::Account {
            field_value: 1,
            account_id,
        };

        let fee = SerializedType::Amount {
            field_value: 8,
            value: AmountValue::Xrp(self.params.fee as u64 | 0x4000000000000000),
        };

        let sequence = SerializedType::Uint32 {
            field_value: 4,
            value: self.params.sequence,
        };

        let public_key = SerializedType::Blob {
            field_value: 3,
            buffer: self.params.public_key.to_vec(),
        };

        let mut members = vec![tx_type, account, fee, sequence, public_key];

        if let Some(flags) = self.params.flags {
            members.push(SerializedType::Uint32 {
                field_value: 2,
                value: flags,
            });
        }

        if let Some(ticket_seq) = self.params.ticket_sequence {
            members.push(SerializedType::Uint32 {
                field_value: 41,
                value: ticket_seq,
            });
        }

        match self.params.transaction_type {
            RippleTransactionType::Payment => {
                let dest = SerializedType::Account {
                    field_value: 3,
                    account_id: self.params.destination,
                };
                let dest_tag = SerializedType::Uint32 {
                    field_value: 14,
                    value: self.params.destination_tag,
                };
                let amount_value = match &self.params.token {
                    Some(token) => AmountValue::Issued(token.to_issued_amount(self.params.amount)?),
                    None => AmountValue::Xrp(self.params.amount | 0x4000000000000000),
                };
                let amount = SerializedType::Amount {
                    field_value: 1,
                    value: amount_value,
                };
                members.push(dest);
                members.push(dest_tag);
                members.push(amount);

                if let Some(send_max) = &self.params.send_max {
                    let sm_val = match send_max {
                        RippleAmount::Xrp(drops) => AmountValue::Xrp(*drops | 0x4000000000000000),
                        RippleAmount::Issued { token, amount } => {
                            AmountValue::Issued(token.to_issued_amount(*amount)?)
                        }
                    };
                    members.push(SerializedType::Amount {
                        field_value: 9,
                        value: sm_val,
                    });
                }
            }
            RippleTransactionType::TicketCreate => {
                let ticket_count = self.params.ticket_count.ok_or_else(|| {
                    TransactionError::Message(format!(
                        "TicketCreate transaction requires ticket_count in {}..={}",
                        MIN_TICKET_COUNT, MAX_TICKET_COUNT
                    ))
                })?;
                members.push(SerializedType::Uint32 {
                    field_value: 40,
                    value: ticket_count,
                });
            }
            RippleTransactionType::TrustSet => {
                let token = self.params.token.as_ref().ok_or_else(|| {
                    TransactionError::Message(
                        "TrustSet transaction requires a token (LimitAmount)".to_string(),
                    )
                })?;
                let limit_issued = token.to_issued_amount(self.params.amount)?;
                let limit_amount = SerializedType::Amount {
                    field_value: 3,
                    value: AmountValue::Issued(limit_issued),
                };
                members.push(limit_amount);

                if let Some(q_in) = self.params.quality_in {
                    members.push(SerializedType::Uint32 {
                        field_value: 20,
                        value: q_in,
                    });
                }
                if let Some(q_out) = self.params.quality_out {
                    members.push(SerializedType::Uint32 {
                        field_value: 21,
                        value: q_out,
                    });
                }
            }
        }

        let mut st = SerializedType::Object {
            field_value: 0,
            members,
        };

        let memos: Vec<SerializedType> = self
            .params
            .memos
            .iter()
            .map(|memo| {
                let memo_type = SerializedType::Blob {
                    field_value: 12,
                    buffer: "payment".as_bytes().to_vec(),
                };
                let memo = SerializedType::Blob {
                    field_value: 13,
                    buffer: memo.as_bytes().to_vec(),
                };
                SerializedType::Object {
                    field_value: 10,
                    members: vec![memo_type, memo],
                }
            })
            .collect();

        if !memos.is_empty() {
            st.add(SerializedType::Array {
                field_value: 9,
                elems: memos,
            })?
        }

        if let Some(sig) = &self.signature {
            let sig = Signature::parse_standard_slice(sig)
                .map_err(|error| TransactionError::Crate("libsecp256k1", format!("{:?}", error)))?
                .serialize_der()
                .as_ref()
                .to_vec();
            let sig = SerializedType::Blob {
                field_value: 4,
                buffer: sig,
            };
            st.add(sig)?;
        }

        // Ascendingly sort the object's members by SerializedTypeID. If SerializedTypeIDs
        // are equal, ascendingly sort them by field value
        st.sort()?;

        Ok(st)
    }

    fn from_st(st: &SerializedType) -> Result<Self, TransactionError> {
        if let SerializedType::Object { members, .. } = st {
            let mut transaction_type = RippleTransactionType::Payment;
            let mut has_transaction_type = false;
            let mut source = [0u8; 20];
            let mut destination = [0u8; 20];
            let mut fee = 0;
            let mut sequence = 0;
            let mut has_sequence = false;
            let mut destination_tag = 0;
            let mut amount = 0;
            let mut token: Option<RippleToken> = None;
            let mut send_max: Option<RippleAmount> = None;
            let mut flags: Option<u32> = None;
            let mut quality_in: Option<u32> = None;
            let mut quality_out: Option<u32> = None;
            let mut ticket_count: Option<u32> = None;
            let mut ticket_sequence: Option<u32> = None;
            let mut memos = vec![];
            let mut public_key = [0u8; 33];
            let mut signature: Option<Vec<u8>> = None;
            let mut seen_fields: std::collections::HashSet<(SerializedTypeID, u32)> =
                std::collections::HashSet::new();

            for mem in members {
                if !seen_fields.insert((mem.typ(), mem.val())) {
                    return Err(TransactionError::Message(format!(
                        "Duplicate transaction field: type {} field value {}",
                        mem.typ(),
                        mem.val(),
                    )));
                }
                match mem {
                    SerializedType::Account {
                        field_value,
                        account_id,
                        ..
                    } => {
                        if *field_value == 3 {
                            destination = *account_id;
                        } else if *field_value == 1 {
                            // Store source account (field 1) for later hash160(public_key) verification.
                            source = *account_id;
                        } else {
                            return Err(TransactionError::Message(format!(
                                "Invalid field value {} for field serialized type 'account'",
                                *field_value,
                            )));
                        }
                    }
                    SerializedType::Amount {
                        field_value, value, ..
                    } => {
                        if *field_value == 1 {
                            match value {
                                AmountValue::Xrp(v) => {
                                    amount = *v & !0x4000000000000000;
                                }
                                AmountValue::Issued(iou) => {
                                    let (decoded_token, decoded_amount) =
                                        iou.to_token_and_amount(DEFAULT_TOKEN_DECIMALS)?;
                                    token = Some(decoded_token);
                                    amount = decoded_amount;
                                }
                            }
                        } else if *field_value == 3 {
                            // LimitAmount for TrustSet
                            match value {
                                AmountValue::Issued(iou) => {
                                    let (decoded_token, decoded_amount) =
                                        iou.to_token_and_amount(DEFAULT_TOKEN_DECIMALS)?;
                                    token = Some(decoded_token);
                                    amount = decoded_amount;
                                }
                                AmountValue::Xrp(_) => {
                                    return Err(TransactionError::Message(
                                        "LimitAmount cannot be native XRP".to_string(),
                                    ));
                                }
                            }
                        } else if *field_value == 8 {
                            match value {
                                AmountValue::Xrp(v) => {
                                    let raw_fee = *v & !0x4000000000000000;
                                    fee = u32::try_from(raw_fee).map_err(|_| {
                                        TransactionError::Message(format!(
                                            "Fee {} exceeds u32::MAX",
                                            raw_fee
                                        ))
                                    })?;
                                }
                                AmountValue::Issued(_) => {
                                    return Err(TransactionError::Message(
                                        "Transaction fee must be native XRP".to_string(),
                                    ));
                                }
                            }
                        } else if *field_value == 9 {
                            match value {
                                AmountValue::Xrp(v) => {
                                    send_max = Some(RippleAmount::Xrp(*v & !0x4000000000000000));
                                }
                                AmountValue::Issued(iou) => {
                                    let (decoded_token, decoded_amount) =
                                        iou.to_token_and_amount(DEFAULT_TOKEN_DECIMALS)?;
                                    send_max = Some(RippleAmount::Issued {
                                        token: decoded_token,
                                        amount: decoded_amount,
                                    });
                                }
                            }
                        } else {
                            return Err(TransactionError::Message(format!(
                                "Invalid field value {} for serialized type 'amount'",
                                *field_value,
                            )));
                        }
                    }
                    SerializedType::Array { field_value, elems } => {
                        if *field_value == 9 {
                            for elem in elems {
                                if let SerializedType::Object {
                                    field_value,
                                    members,
                                } = elem
                                {
                                    if *field_value == 10 {
                                        for mem in members {
                                            if let SerializedType::Blob {
                                                field_value,
                                                buffer,
                                            } = mem
                                            {
                                                if *field_value == 12 {
                                                    // we skip the deserialization of memo_type
                                                } else if *field_value == 13 {
                                                    match String::from_utf8(buffer.clone()) {
                                                        Ok(memo) => memos.push(memo),
                                                        Err(_) => {
                                                            return Err(TransactionError::Message(
                                                                "Invalid memo".to_string(),
                                                            ))
                                                        }
                                                    }
                                                } else {
                                                    return Err(TransactionError::Message(format!(
                                                        "Invalid field value {} for serialized type",
                                                        *field_value,
                                                    )));
                                                }
                                            }
                                        }
                                    } else {
                                        return Err(TransactionError::Message(format!(
                                            "Invalid field value {} for serialized type 'object'",
                                            *field_value,
                                        )));
                                    }
                                } else {
                                    return Err(TransactionError::Message(
                                        "None object array elements not allowed".to_string(),
                                    ));
                                }
                            }
                        } else {
                            return Err(TransactionError::Message(format!(
                                "Invalid field value {} for serialized type 'array'",
                                *field_value,
                            )));
                        }
                    }
                    SerializedType::Blob {
                        field_value,
                        buffer,
                    } => {
                        if *field_value == 3 {
                            if buffer.len() != 33 {
                                return Err(TransactionError::Message(format!(
                                    "Invalid public key length {}",
                                    buffer.len(),
                                )));
                            }
                            public_key.copy_from_slice(buffer);
                        } else if *field_value == 4 {
                            if !(70..=72).contains(&buffer.len()) {
                                return Err(TransactionError::Message(format!(
                                    "Invalid signature length {}",
                                    buffer.len(),
                                )));
                            }
                            let sig = Signature::parse_der(buffer)
                                .map_err(|error| {
                                    TransactionError::Crate("libsecp256k1", format!("{:?}", error))
                                })?
                                .serialize()
                                .to_vec();
                            signature = Some(sig);
                        } else {
                            return Err(TransactionError::Message(format!(
                                "Invalid field value {} for serialized type 'blob'",
                                *field_value,
                            )));
                        }
                    }
                    SerializedType::Uint32 { field_value, value } => {
                        if *field_value == 2 {
                            flags = Some(*value);
                        } else if *field_value == 4 {
                            sequence = *value;
                            has_sequence = true;
                        } else if *field_value == 14 {
                            destination_tag = *value;
                        } else if *field_value == 20 {
                            quality_in = Some(*value);
                        } else if *field_value == 21 {
                            quality_out = Some(*value);
                        } else if *field_value == 40 {
                            ticket_count = Some(*value);
                        } else if *field_value == 41 {
                            ticket_sequence = Some(*value);
                        } else {
                            return Err(TransactionError::Message(format!(
                                "Invalid field value {} for serialized type 'integer'",
                                *field_value,
                            )));
                        }
                    }
                    SerializedType::Uint16 { field_value, value } => {
                        if *field_value == 2 {
                            has_transaction_type = true;
                            transaction_type = match *value {
                                0 => RippleTransactionType::Payment,
                                10 => RippleTransactionType::TicketCreate,
                                20 => RippleTransactionType::TrustSet,
                                other => {
                                    return Err(TransactionError::Message(format!(
                                        "Unsupported transaction type {}",
                                        other
                                    )))
                                }
                            };
                        }
                    }
                    SerializedType::Object { .. } => {
                        return Err(TransactionError::Message(
                            "Serialized type 'object' not allowd in first layer deserialization"
                                .to_string(),
                        ))
                    }
                }
            }

            if !has_transaction_type {
                return Err(TransactionError::Message(
                    "Missing required TransactionType field".to_string(),
                ));
            }
            if !has_sequence {
                return Err(TransactionError::Message(
                    "Missing required Sequence field".to_string(),
                ));
            }

            // Enforce that Account(source) matches the signer public key hash.
            let derived_source = hash160(&public_key);
            if source != derived_source.as_slice() {
                return Err(TransactionError::Message(format!(
                    "Invalid source account: expected {}, got {}",
                    hex::encode(derived_source),
                    hex::encode(source),
                )));
            }

            let mut tx = RippleTransaction::new(&RippleTransactionParameters {
                transaction_type,
                destination,
                fee,
                sequence,
                destination_tag,
                amount,
                token,
                send_max,
                flags,
                quality_in,
                quality_out,
                ticket_count,
                ticket_sequence,
                memos,
                public_key,
            })?;

            if signature.is_some() {
                tx.signature = signature;
            }

            Ok(tx)
        } else {
            Err(TransactionError::Message(
                "Deserialization of none object serialized type not allowed for Ripple transaction"
                    .to_string(),
            ))
        }
    }

    pub fn set_public_key(&mut self, pk: Vec<u8>) -> Result<(), TransactionError> {
        self.params.public_key = pk.try_into().unwrap();
        Ok(())
    }
}

#[derive(Eq, PartialEq, Hash, Debug, Clone)]
pub struct RippleTransactionId {
    pub txid: Vec<u8>,
}

impl TransactionId for RippleTransactionId {}

impl fmt::Display for RippleTransactionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(&self.txid).to_uppercase())
    }
}

#[derive(PartialEq, Eq, Hash, Clone, Copy)]
enum SerializedTypeID {
    Uint16 = 1,
    Uint32 = 2,
    Amount = 6,
    VL = 7,
    Account = 8,
    // 9-13 are reserved
    Object = 14,
    Array = 15,
}

impl SerializedTypeID {
    fn from_u8(b: u8) -> Result<Self, TransactionError> {
        match b {
            1 => Ok(Self::Uint16),
            2 => Ok(Self::Uint32),
            6 => Ok(Self::Amount),
            7 => Ok(Self::VL),
            8 => Ok(Self::Account),
            14 => Ok(Self::Object),
            15 => Ok(Self::Array),
            _ => Err(TransactionError::Message(format!(
                "Unsupported serialized type id {}",
                b,
            ))),
        }
    }
}

impl fmt::Display for SerializedTypeID {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Uint16 => write!(f, "Uint16"),
            Self::Uint32 => write!(f, "Uint32"),
            Self::Amount => write!(f, "Amount"),
            Self::VL => write!(f, "Blob"),
            Self::Account => write!(f, "Account"),
            Self::Object => write!(f, "Object"),
            Self::Array => write!(f, "Array"),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum AmountValue {
    Xrp(u64),
    Issued(IssuedAmount),
}

#[derive(Clone, Debug, Eq)]
enum SerializedType {
    Account {
        field_value: u32,
        account_id: [u8; 20],
    },

    Amount {
        field_value: u32,
        value: AmountValue,
    },

    Uint16 {
        field_value: u32,
        value: u16,
    },

    Uint32 {
        field_value: u32,
        value: u32,
    },

    Blob {
        field_value: u32,
        buffer: Vec<u8>,
    },

    Array {
        field_value: u32,
        elems: Vec<SerializedType>,
    },

    Object {
        field_value: u32,
        members: Vec<SerializedType>,
    },
}

impl PartialEq for SerializedType {
    fn eq(&self, other: &Self) -> bool {
        let typ0 = self.typ() as u32;
        let val0 = self.val();
        let typ1 = other.typ() as u32;
        let val1 = other.val();

        typ0 == typ1 && val0 == val1
    }
}

impl Ord for SerializedType {
    fn cmp(&self, other: &Self) -> Ordering {
        let typ0 = self.typ() as u32;
        let val0 = self.val();
        let typ1 = other.typ() as u32;
        let val1 = other.val();

        if typ0 < typ1 {
            Ordering::Less
        } else if typ0 > typ1 {
            Ordering::Greater
        } else if val0 < val1 {
            Ordering::Less
        } else if val0 > val1 {
            Ordering::Greater
        } else {
            Ordering::Equal
        }
    }
}

impl PartialOrd for SerializedType {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn serialize_len(mut len: u32) -> Result<Vec<u8>, TransactionError> {
    if len <= 192 {
        Ok(vec![len as u8])
    } else if len <= 12480 {
        len -= 193;
        let b0 = 193 + (len >> 8) as u8;
        let b1 = (len & 0xff) as u8;
        Ok(vec![b0, b1])
    } else if len <= 918744 {
        len -= 12481;
        let b0 = 241 + (len >> 16) as u8;
        let b1 = ((len >> 8) & 0xff) as u8;
        let b2 = (len & 0xff) as u8;
        Ok(vec![b0, b1, b2])
    } else {
        Err(TransactionError::Message(
            "Maximum length exceeded".to_string(),
        ))
    }
}

fn deserialize_len(stream: &mut &[u8]) -> Result<u32, TransactionError> {
    const VL_LEN_TWO_BYTE_BASE: u32 = 193;
    const VL_LEN_THREE_BYTE_BASE: u32 = 12481;
    const VL_LEN_MAX: u32 = 918744;

    let mut b = [0u8; 1];
    stream.read_exact(&mut b)?;

    match b[0] {
        (..=192) => Ok(b[0] as u32),
        (193..=240) => {
            let mut buf = [0u8; 1];
            stream.read_exact(&mut buf)?;
            let len = VL_LEN_TWO_BYTE_BASE + (((b[0] - 193) as u32) << 8) + (buf[0] as u32);
            Ok(len)
        }
        (241..=254) => {
            let mut buf = [0u8; 2];
            stream.read_exact(&mut buf)?;
            let len = VL_LEN_THREE_BYTE_BASE
                + (((b[0] - 241) as u32) << 16)
                + ((buf[0] as u32) << 8)
                + (buf[1] as u32);
            if len > VL_LEN_MAX {
                return Err(TransactionError::Message(
                    "Maximum length exceeded".to_string(),
                ));
            }
            Ok(len)
        }
        255 => Err(TransactionError::Message(
            "Invalid VL length prefix 255".to_string(),
        )),
    }
}

fn serialize_type(typ: SerializedTypeID, val: u32) -> Result<Vec<u8>, TransactionError> {
    let typ = typ as u32;

    if !(..256).contains(&typ) || !(..256).contains(&val) {
        return Err(TransactionError::Message("Number out of range".to_string()));
    }

    if typ < 16 {
        if val < 16 {
            // common type, common val
            Ok(vec![((typ << 4) | val) as u8])
        } else {
            // common type, uncommon val
            let b0 = (typ << 4) as u8;
            let b1 = val as u8;
            Ok(vec![b0, b1])
        }
    } else if val < 16 {
        // uncommon type, common val
        let b0 = val as u8;
        let b1 = typ as u8;
        Ok(vec![b0, b1])
    } else {
        // uncommon type, uncommon val
        let b0 = 0;
        let b1 = typ as u8;
        let b2 = val as u8;
        Ok(vec![b0, b1, b2])
    }
}

fn deserialize_type(stream: &mut &[u8]) -> Result<(u8, u8), TransactionError> {
    let mut b = [0u8; 1];
    stream.read_exact(&mut b)?;

    match (b[0] & 0xf0 == 0, b[0] & 0x0f == 0) {
        // both higher and lower 4 bits are zero
        (true, true) => {
            let mut buf = [0u8; 2];
            stream.read_exact(&mut buf)?;
            Ok((buf[0], buf[1]))
        }
        // only higher 4 bits are zero
        (true, false) => {
            let mut buf = [0u8; 1];
            stream.read_exact(&mut buf)?;
            Ok((buf[0], b[0]))
        }
        // only lower 4 bits are zero
        (false, true) => {
            let mut buf = [0u8; 1];
            stream.read_exact(&mut buf)?;
            Ok((b[0] >> 4, buf[0]))
        }
        // neither higher 4 bits nor lower 4 bits are zero
        (false, false) => Ok(((b[0] & 0xf0) >> 4, b[0] & 0x0f)),
    }
}

impl SerializedType {
    fn typ(&self) -> SerializedTypeID {
        match self {
            Self::Account { .. } => SerializedTypeID::Account,
            Self::Amount { .. } => SerializedTypeID::Amount,
            Self::Uint16 { .. } => SerializedTypeID::Uint16,
            Self::Uint32 { .. } => SerializedTypeID::Uint32,
            Self::Blob { .. } => SerializedTypeID::VL,
            Self::Array { .. } => SerializedTypeID::Array,
            Self::Object { .. } => SerializedTypeID::Object,
        }
    }

    fn val(&self) -> u32 {
        match self {
            Self::Account { field_value, .. } => *field_value,
            Self::Amount { field_value, .. } => *field_value,
            Self::Uint16 { field_value, .. } => *field_value,
            Self::Uint32 { field_value, .. } => *field_value,
            Self::Blob { field_value, .. } => *field_value,
            Self::Array { field_value, .. } => *field_value,
            Self::Object { field_value, .. } => *field_value,
        }
    }

    fn serialize_type(&self) -> Result<Vec<u8>, TransactionError> {
        serialize_type(self.typ(), self.val())
    }

    fn serialize(&self) -> Result<Vec<u8>, TransactionError> {
        match self {
            Self::Amount { value, .. } => match value {
                AmountValue::Xrp(v) => Ok(v.to_be_bytes().to_vec()),
                AmountValue::Issued(iou) => Ok(iou.to_bytes().to_vec()),
            },
            Self::Uint16 { value, .. } => Ok(value.to_be_bytes().to_vec()),
            Self::Uint32 { value, .. } => Ok(value.to_be_bytes().to_vec()),
            Self::Account { account_id, .. } => {
                let mut stream = serialize_len(account_id.len() as u32)?;
                stream.extend(account_id.to_vec());
                Ok(stream)
            }
            Self::Blob { buffer, .. } => {
                let mut stream = serialize_len(buffer.len() as u32)?;
                stream.extend(buffer);
                Ok(stream)
            }
            Self::Array { elems, .. } => {
                let mut stream = vec![];
                for elem in elems {
                    stream.extend(elem.serialize_type()?);
                    stream.extend(elem.serialize()?);
                    stream.extend(serialize_type(SerializedTypeID::Object, 1)?);
                }
                Ok(stream)
            }
            Self::Object { members, .. } => {
                let mut stream = vec![];
                for mem in members {
                    stream.extend(mem.serialize_type()?);
                    stream.extend(mem.serialize()?);
                    match mem.typ() {
                        SerializedTypeID::Array | SerializedTypeID::Object => {
                            stream.extend(serialize_type(mem.typ(), 1)?)
                        }
                        _ => {}
                    }
                }
                Ok(stream)
            }
        }
    }

    fn deserialize(
        stream: &mut &[u8],
        typ: SerializedTypeID,
        field_value: u32,
    ) -> Result<Self, TransactionError> {
        match typ {
            SerializedTypeID::Account => {
                // Firstly we extract the length of the account id
                let len = deserialize_len(stream)?;
                if len != 20 {
                    return Err(TransactionError::Message(format!(
                        "Invalid account length {}",
                        len,
                    )));
                }

                // Then we extract the account id
                let mut account_id = [0u8; 20];
                stream.read_exact(&mut account_id)?;

                // Return the ST
                Ok(SerializedType::Account {
                    field_value,
                    account_id,
                })
            }
            SerializedTypeID::Amount => {
                let mut first_eight = [0u8; 8];
                stream.read_exact(&mut first_eight)?;

                // Bit 63 (first_eight[0] & 0x80) indicates whether this is an Issued Currency (1) or native XRP (0).
                let value = if first_eight[0] & 0x80 == 0 {
                    AmountValue::Xrp(u64::from_be_bytes(first_eight))
                } else {
                    let mut raw_iou = [0u8; 48];
                    raw_iou[0..8].copy_from_slice(&first_eight);
                    stream.read_exact(&mut raw_iou[8..48])?;
                    AmountValue::Issued(IssuedAmount::from_bytes(&raw_iou)?)
                };

                // Return the ST
                Ok(SerializedType::Amount { field_value, value })
            }
            SerializedTypeID::Uint16 => {
                let mut value = [0u8; 2];
                stream.read_exact(&mut value)?;
                let value = u16::from_be_bytes(value);

                // Return the ST
                Ok(SerializedType::Uint16 { field_value, value })
            }
            SerializedTypeID::Uint32 => {
                let mut value = [0u8; 4];
                stream.read_exact(&mut value)?;
                let value = u32::from_be_bytes(value);

                // Return the ST
                Ok(SerializedType::Uint32 { field_value, value })
            }
            SerializedTypeID::VL => {
                // Firstly we extract the length of the blob
                let len = deserialize_len(stream)?;

                // Then we extract the blob according to its length
                let mut buffer = vec![0u8; len as usize];
                stream.read_exact(&mut buffer)?;

                // Return the ST
                Ok(SerializedType::Blob {
                    field_value,
                    buffer,
                })
            }
            SerializedTypeID::Array => {
                let mut array = SerializedType::Array {
                    field_value,
                    elems: vec![],
                };
                loop {
                    let (typ, fv) = deserialize_type(stream)?;
                    let typ = SerializedTypeID::from_u8(typ)?;

                    // we have reached the end of the array
                    if typ == SerializedTypeID::Array && fv == 1 {
                        break;
                    }

                    let st = Self::deserialize(stream, typ, fv as u32)?;
                    array.add(st)?;
                }
                Ok(array)
            }
            SerializedTypeID::Object => {
                let mut obj = SerializedType::Object {
                    field_value,
                    members: vec![],
                };
                loop {
                    let (typ, fv) = deserialize_type(stream)?;
                    let typ = SerializedTypeID::from_u8(typ)?;

                    // we have reached the end of the object
                    if typ == SerializedTypeID::Object && fv == 1 {
                        break;
                    }

                    let st = Self::deserialize(stream, typ, fv as u32)?;
                    obj.add(st)?;
                }
                Ok(obj)
            }
        }
    }

    fn add(&mut self, st: SerializedType) -> Result<(), TransactionError> {
        match self {
            SerializedType::Object { members, .. } => {
                members.push(st);
                Ok(())
            }
            SerializedType::Array { elems, .. } => {
                elems.push(st);
                Ok(())
            }
            _ => Err(TransactionError::Message(
                "Adding fields to neither an object or an array".to_string(),
            )),
        }
    }

    fn sort(&mut self) -> Result<(), TransactionError> {
        match self {
            SerializedType::Object { members, .. } => {
                members.sort();
                Ok(())
            }
            _ => Err(TransactionError::Message(
                "Sorting non-object ST".to_string(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        encode_currency_code, trust_set_flags, IssuedAmount, RippleAddress, RippleAmount,
        RippleFormat, RipplePublicKey, RippleToken, RippleTransactionType, DEFAULT_TOKEN_DECIMALS,
        MAX_TICKET_COUNT, MIN_TICKET_COUNT, RLUSD_CURRENCY_CODE, RLUSD_MAINNET_ISSUER,
        RLUSD_TESTNET_ISSUER,
    };

    use super::{
        deserialize_len, serialize_len, AmountValue, RippleTransaction,
        RippleTransactionParameters, SerializedType,
    };
    use anychain_core::{
        crypto::{hash160, sha512},
        hex, PublicKey, Transaction, TransactionError,
    };
    use libsecp256k1::{self, Message, SecretKey};
    use std::str::FromStr;

    #[test]
    fn test_tx_gen() {
        let sk_from = [
            1u8, 1, 1, 1, 1, 117, 1, 1, 1, 1, 1, 1, 118, 1, 1, 92, 1, 1, 1, 1, 1, 3, 1, 1, 1, 1, 1,
            1, 1, 1, 1, 1,
        ];

        let sk_to = [
            1u8, 1, 8, 1, 33, 17, 1, 1, 1, 99, 1, 1, 18, 1, 1, 2, 1, 1, 1, 1, 1, 37, 1, 1, 101, 7,
            1, 1, 1, 0, 1, 2,
        ];

        let sk_from = SecretKey::parse(&sk_from).unwrap();
        let sk_to = SecretKey::parse(&sk_to).unwrap();

        let pk_from = RipplePublicKey::from_secret_key(&sk_from);
        let pk_to = RipplePublicKey::from_secret_key(&sk_to);

        let from = pk_from.to_address(&RippleFormat::Standard).unwrap();
        let to = pk_to.to_address(&RippleFormat::Standard).unwrap();

        assert_eq!(from.to_string(), "rDZr8KX1A5Ws1DyT7jZd8TPonchDzDGfX2");
        assert_eq!(to.to_string(), "rpnZmX9CW1QoP2uPRgB5mupp9exFyZmuKM");

        let pk_from = pk_from.serialize();

        let params = RippleTransactionParameters::new_xrp_payment(
            to.to_hash160().unwrap(),
            500000,
            39998031,
            50,
            100000000,
            vec!["guai".to_string()],
            pk_from.try_into().unwrap(),
        );

        let mut tx = RippleTransaction::new(&params).unwrap();

        let txid = tx.to_transaction_id().unwrap().txid;
        let msg = Message::parse_slice(&txid).unwrap();
        let sig = libsecp256k1::sign(&msg, &sk_from).0.serialize().to_vec();

        let tx = tx.sign(sig, 0).unwrap();
        let tx = RippleTransaction::from_bytes(&tx).unwrap();

        assert_eq!("120000240262524f2e00000032614000000005f5e10068400000000007a120732102b722a70170451981d269bb52db986c46cd5e46d82628f7770fbc2962a60c5e997446304402200adf9912caaf33ef357031cd46a49c026e5780ca198b1d32dfd252f38fdde572022056b953c08d31b0d68ed6e9ffb810fd8deeefbad21d08f82527bbfa3ec6de0330811489af78f1b802fca6dfaa06c9b6807d2288a9c3be83140bd52483842334109d52935847c4bc188a04998ff9ea7c077061796d656e747d0467756169e1f1", tx.to_string());
    }

    #[test]
    fn test_tx_from_str() {
        let tx = "120000240262524f2e00000032614000000005f5e10068400000000007a120732102b722a70170451981d269bb52db986c46cd5e46d82628f7770fbc2962a60c5e997446304402200adf9912caaf33ef357031cd46a49c026e5780ca198b1d32dfd252f38fdde572022056b953c08d31b0d68ed6e9ffb810fd8deeefbad21d08f82527bbfa3ec6de0330811489af78f1b802fca6dfaa06c9b6807d2288a9c3be83140bd52483842334109d52935847c4bc188a04998ff9ea7c077061796d656e747d0467756169e1f1";
        let tx = RippleTransaction::from_str(tx).unwrap();

        assert_eq!(tx.params.transaction_type, RippleTransactionType::Payment);
        assert_eq!(
            tx.params.destination,
            [
                11, 213, 36, 131, 132, 35, 52, 16, 157, 82, 147, 88, 71, 196, 188, 24, 138, 4, 153,
                143
            ]
        );
        assert_eq!(tx.params.fee, 500000);
        assert_eq!(tx.params.sequence, 39998031);
        assert_eq!(tx.params.destination_tag, 50);
        assert_eq!(tx.params.amount, 100000000);
        assert!(tx.params.token.is_none());
        assert_eq!(tx.params.memos.len(), 1);
        assert_eq!(
            tx.params.public_key,
            [
                2, 183, 34, 167, 1, 112, 69, 25, 129, 210, 105, 187, 82, 219, 152, 108, 70, 205,
                94, 70, 216, 38, 40, 247, 119, 15, 188, 41, 98, 166, 12, 94, 153
            ]
        );
        let expected_signagure: Vec<u8> = [
            10, 223, 153, 18, 202, 175, 51, 239, 53, 112, 49, 205, 70, 164, 156, 2, 110, 87, 128,
            202, 25, 139, 29, 50, 223, 210, 82, 243, 143, 221, 229, 114, 86, 185, 83, 192, 141, 49,
            176, 214, 142, 214, 233, 255, 184, 16, 253, 141, 238, 239, 186, 210, 29, 8, 248, 37,
            39, 187, 250, 62, 198, 222, 3, 48,
        ]
        .into();
        assert_eq!(tx.signature, Some(expected_signagure));
    }

    #[test]
    fn test_tx_from_str_rejects_tampered_source_account() {
        let tx = "120000240262524f2e00000032614000000005f5e10068400000000007a120732102b722a70170451981d269bb52db986c46cd5e46d82628f7770fbc2962a60c5e997446304402200adf9912caaf33ef357031cd46a49c026e5780ca198b1d32dfd252f38fdde572022056b953c08d31b0d68ed6e9ffb810fd8deeefbad21d08f82527bbfa3ec6de0330811489af78f1b802fca6dfaa06c9b6807d2288a9c3be83140bd52483842334109d52935847c4bc188a04998ff9ea7c077061796d656e747d0467756169e1f1";

        // Tamper source account (field 0x81 + len 0x14 + 20-byte payload) but keep SigningPubKey unchanged.
        let tampered = tx.replacen(
            "811489af78f1b802fca6dfaa06c9b6807d2288a9c3b",
            "811400af78f1b802fca6dfaa06c9b6807d2288a9c3b",
            1,
        );

        let err = RippleTransaction::from_str(&tampered).unwrap_err();
        assert!(matches!(
            err,
            TransactionError::Message(msg) if msg.contains("Invalid source account")
        ));
    }

    #[test]
    fn test_currency_code_encoding() {
        let rlusd = encode_currency_code("RLUSD").unwrap();
        assert_eq!(rlusd, RLUSD_CURRENCY_CODE);
        assert_eq!(
            hex::encode(rlusd).to_uppercase(),
            "524C555344000000000000000000000000000000"
        );

        let rlusd_hex = encode_currency_code("524C555344000000000000000000000000000000").unwrap();
        assert_eq!(rlusd_hex, RLUSD_CURRENCY_CODE);

        let usd = encode_currency_code("USD").unwrap();
        assert_eq!(
            hex::encode(usd).to_uppercase(),
            "0000000000000000000000005553440000000000"
        );

        assert!(encode_currency_code("XRP").is_err());
    }

    #[test]
    fn test_issued_amount_encoding_and_roundtrip() {
        let issuer = RippleAddress::from_str(RLUSD_MAINNET_ISSUER)
            .unwrap()
            .to_hash160()
            .unwrap();

        // 100.50 RLUSD with 6 decimals = 100_500_000 smallest units -> 1005000000000000 * 10^-13
        let amt = IssuedAmount::rlusd_mainnet(100_500_000, DEFAULT_TOKEN_DECIMALS).unwrap();
        assert!(!amt.is_negative);
        assert_eq!(amt.mantissa, 1_005_000_000_000_000);
        assert_eq!(amt.exponent, -13);
        assert_eq!(amt.currency, RLUSD_CURRENCY_CODE);
        assert_eq!(amt.issuer, issuer);
        assert_eq!(
            amt.to_smallest_unit(DEFAULT_TOKEN_DECIMALS).unwrap(),
            100_500_000
        );

        let amt_from_str = IssuedAmount::from_smallest_unit_str(
            "100500000",
            DEFAULT_TOKEN_DECIMALS,
            "RLUSD",
            issuer,
        )
        .unwrap();
        assert_eq!(amt, amt_from_str);

        // Decimal points in strings must be rejected (strings must represent integer smallest units)
        assert!(IssuedAmount::from_smallest_unit_str(
            "100.50",
            DEFAULT_TOKEN_DECIMALS,
            "RLUSD",
            issuer
        )
        .is_err());

        let bytes = amt.to_bytes();
        let decoded = IssuedAmount::from_bytes(&bytes).unwrap();
        assert_eq!(amt, decoded);

        // Zero amount test (used to remove a trust line)
        let zero_amt = IssuedAmount::rlusd_mainnet(0, DEFAULT_TOKEN_DECIMALS).unwrap();
        assert_eq!(zero_amt.mantissa, 0);
        assert_eq!(zero_amt.encode_value_bits(), 0x8000_0000_0000_0000);
        let zero_decoded = IssuedAmount::from_bytes(&zero_amt.to_bytes()).unwrap();
        assert_eq!(zero_amt, zero_decoded);
    }

    #[test]
    fn test_rlusd_payment_tx_roundtrip() {
        let sk_from = [
            1u8, 1, 1, 1, 1, 117, 1, 1, 1, 1, 1, 1, 118, 1, 1, 92, 1, 1, 1, 1, 1, 3, 1, 1, 1, 1, 1,
            1, 1, 1, 1, 1,
        ];
        let sk_to = [
            1u8, 1, 8, 1, 33, 17, 1, 1, 1, 99, 1, 1, 18, 1, 1, 2, 1, 1, 1, 1, 1, 37, 1, 1, 101, 7,
            1, 1, 1, 0, 1, 2,
        ];

        let sk_from = SecretKey::parse(&sk_from).unwrap();
        let sk_to = SecretKey::parse(&sk_to).unwrap();

        let pk_from = RipplePublicKey::from_secret_key(&sk_from);
        let pk_to = RipplePublicKey::from_secret_key(&sk_to);
        let to = pk_to.to_address(&RippleFormat::Standard).unwrap();

        // 25.75 RLUSD with 6 decimals = 25_750_000 smallest units
        let rlusd_token = RippleToken::rlusd_mainnet(DEFAULT_TOKEN_DECIMALS).unwrap();
        let rlusd_amount = 25_750_000;

        let params = RippleTransactionParameters::new_issued_payment(
            to.to_hash160().unwrap(),
            12,
            100,
            42,
            (rlusd_token.clone(), rlusd_amount),
            vec!["rlusd-payment".to_string()],
            pk_from.serialize().try_into().unwrap(),
        );

        let mut tx = RippleTransaction::new(&params).unwrap();
        let digest = tx.to_transaction_id().unwrap().txid;
        let msg = Message::parse_slice(&digest).unwrap();
        let sig = libsecp256k1::sign(&msg, &sk_from).0.serialize().to_vec();

        let signed_bytes = tx.sign(sig.clone(), 0).unwrap();
        let decoded_tx = RippleTransaction::from_bytes(&signed_bytes).unwrap();

        assert_eq!(
            decoded_tx.params.transaction_type,
            RippleTransactionType::Payment
        );
        assert_eq!(decoded_tx.params.destination, to.to_hash160().unwrap());
        assert_eq!(decoded_tx.params.fee, 12);
        assert_eq!(decoded_tx.params.sequence, 100);
        assert_eq!(decoded_tx.params.destination_tag, 42);
        assert_eq!(decoded_tx.params.amount, rlusd_amount);
        assert_eq!(decoded_tx.params.token, Some(rlusd_token));
        assert_eq!(decoded_tx.params.memos, vec!["rlusd-payment".to_string()]);
        assert_eq!(decoded_tx.signature, Some(sig));
    }

    #[test]
    fn test_rlusd_trust_set_tx_roundtrip() {
        let sk_from = [
            1u8, 1, 1, 1, 1, 117, 1, 1, 1, 1, 1, 1, 118, 1, 1, 92, 1, 1, 1, 1, 1, 3, 1, 1, 1, 1, 1,
            1, 1, 1, 1, 1,
        ];
        let sk_from = SecretKey::parse(&sk_from).unwrap();
        let pk_from = RipplePublicKey::from_secret_key(&sk_from);

        // 1,000,000,000 RLUSD with 6 decimals = 1_000_000_000_000_000 smallest units
        let rlusd_token = RippleToken::rlusd_mainnet(DEFAULT_TOKEN_DECIMALS).unwrap();
        let limit_amount = 1_000_000_000_000_000;

        let params = RippleTransactionParameters::new_trust_set(
            12,
            101,
            limit_amount,
            rlusd_token.clone(),
            Some(trust_set_flags::TF_SET_NO_RIPPLE),
            vec![],
            pk_from.serialize().try_into().unwrap(),
        );

        let mut tx = RippleTransaction::new(&params).unwrap();
        let digest = tx.to_transaction_id().unwrap().txid;
        let msg = Message::parse_slice(&digest).unwrap();
        let sig = libsecp256k1::sign(&msg, &sk_from).0.serialize().to_vec();

        let signed_bytes = tx.sign(sig.clone(), 0).unwrap();
        let decoded_tx = RippleTransaction::from_bytes(&signed_bytes).unwrap();

        assert_eq!(
            decoded_tx.params.transaction_type,
            RippleTransactionType::TrustSet
        );
        assert_eq!(decoded_tx.params.fee, 12);
        assert_eq!(decoded_tx.params.sequence, 101);
        assert_eq!(decoded_tx.params.amount, limit_amount);
        assert_eq!(decoded_tx.params.token, Some(rlusd_token));
        assert_eq!(
            decoded_tx.params.flags,
            Some(trust_set_flags::TF_SET_NO_RIPPLE)
        );
        assert_eq!(decoded_tx.signature, Some(sig));
    }

    fn test_keys() -> (SecretKey, [u8; 33], [u8; 20], [u8; 20]) {
        let sk_from_bytes = [
            1u8, 1, 1, 1, 1, 117, 1, 1, 1, 1, 1, 1, 118, 1, 1, 92, 1, 1, 1, 1, 1, 3, 1, 1, 1, 1, 1,
            1, 1, 1, 1, 1,
        ];
        let sk_to_bytes = [
            1u8, 1, 8, 1, 33, 17, 1, 1, 1, 99, 1, 1, 18, 1, 1, 2, 1, 1, 1, 1, 1, 37, 1, 1, 101, 7,
            1, 1, 1, 0, 1, 2,
        ];
        let sk_from = SecretKey::parse(&sk_from_bytes).unwrap();
        let sk_to = SecretKey::parse(&sk_to_bytes).unwrap();
        let pk_from: [u8; 33] = RipplePublicKey::from_secret_key(&sk_from)
            .serialize()
            .try_into()
            .unwrap();
        let pk_to = RipplePublicKey::from_secret_key(&sk_to);
        let mut from_account = [0u8; 20];
        from_account.copy_from_slice(&hash160(&pk_from));
        let to_account = pk_to
            .to_address(&RippleFormat::Standard)
            .unwrap()
            .to_hash160()
            .unwrap();
        (sk_from, pk_from, from_account, to_account)
    }

    fn sign_tx(tx: &mut RippleTransaction, sk: &SecretKey) -> (Vec<u8>, Vec<u8>) {
        let digest = tx.to_transaction_id().unwrap().txid;
        let msg = Message::parse_slice(&digest).unwrap();
        let sig = libsecp256k1::sign(&msg, sk).0.serialize().to_vec();
        let signed_bytes = tx.sign(sig.clone(), 0).unwrap();
        (sig, signed_bytes)
    }

    #[test]
    fn test_ticket_create_serialize_sign_decode_roundtrip() {
        let (sk_from, pk_from, from_account, _) = test_keys();

        let params = RippleTransactionParameters::new_ticket_create(
            12,
            248,
            5,
            vec!["reserve-tickets".to_string()],
            pk_from,
        );
        let mut tx = RippleTransaction::new(&params).unwrap();

        // Verify exact XRPL canonical binary encoding before signing:
        // TransactionType (UInt16, field 2) = 10 -> 12 000a
        // Sequence        (UInt32, field 4) = 248 -> 24 000000f8
        // TicketCount     (UInt32, field 40) = 5 -> 2028 00000005
        // Fee             (Amount, field 8) = 12 drops -> 68 400000000000000c
        // SigningPubKey   (Blob,   field 3) -> 73 21 <33B>
        // Account         (Acct,   field 1) -> 81 14 <20B>
        // Memos           (Array,  field 9) -> f9 ea 7c 07 "payment" 7d 0f "reserve-tickets" e1 f1
        let unsigned_bytes = tx.to_bytes().unwrap();
        let expected_unsigned_hex = format!(
            "12000a24000000f820280000000568400000000000000c7321{}8114{}f9ea7c07{}7d0f{}e1f1",
            hex::encode(pk_from),
            hex::encode(from_account),
            hex::encode(b"payment"),
            hex::encode(b"reserve-tickets"),
        );
        assert_eq!(hex::encode(&unsigned_bytes), expected_unsigned_hex);

        // Unsigned round-trip decode
        let decoded_unsigned = RippleTransaction::from_bytes(&unsigned_bytes).unwrap();
        assert_eq!(decoded_unsigned, tx);
        assert_eq!(
            decoded_unsigned.params.transaction_type,
            RippleTransactionType::TicketCreate
        );
        assert_eq!(decoded_unsigned.params.sequence, 248);
        assert_eq!(decoded_unsigned.params.ticket_count, Some(5));
        assert_eq!(decoded_unsigned.params.ticket_sequence, None);
        assert!(decoded_unsigned.signature.is_none());

        // Verify signing digest ("STX\0" || unsigned_bytes)
        let signing_digest = tx.to_transaction_id().unwrap().txid;
        let mut stx_preimage = vec![b'S', b'T', b'X', 0];
        stx_preimage.extend(&unsigned_bytes);
        assert_eq!(signing_digest, sha512(&stx_preimage)[..32]);

        // Sign and verify signed transaction ID ("TXN\0" || signed_bytes)
        let (sig, signed_bytes) = sign_tx(&mut tx, &sk_from);
        let txid = tx.to_transaction_id().unwrap().txid;
        let mut txn_preimage = vec![b'T', b'X', b'N', 0];
        txn_preimage.extend(&signed_bytes);
        assert_eq!(txid, sha512(&txn_preimage)[..32]);
        assert_ne!(signing_digest, txid);

        // Signed round-trip decode via from_bytes, lowercase from_str, and uppercase from_str
        let decoded_from_bytes = RippleTransaction::from_bytes(&signed_bytes).unwrap();
        let decoded_from_str = RippleTransaction::from_str(&tx.to_string()).unwrap();
        let decoded_from_upper =
            RippleTransaction::from_str(&tx.to_string().to_uppercase()).unwrap();

        for decoded in [&decoded_from_bytes, &decoded_from_str, &decoded_from_upper] {
            assert_eq!(decoded, &tx);
            assert_eq!(
                decoded.params.transaction_type,
                RippleTransactionType::TicketCreate
            );
            assert_eq!(decoded.params.fee, 12);
            assert_eq!(decoded.params.sequence, 248);
            assert_eq!(decoded.params.ticket_count, Some(5));
            assert_eq!(decoded.params.ticket_sequence, None);
            assert_eq!(decoded.params.memos, vec!["reserve-tickets".to_string()]);
            assert_eq!(decoded.signature, Some(sig.clone()));
        }
    }

    #[test]
    fn test_ticket_create_using_ticket_sequence_roundtrip() {
        let (sk_from, pk_from, from_account, _) = test_keys();

        // XRPL permits a TicketCreate transaction to itself consume a TicketSequence
        let params = RippleTransactionParameters::new_ticket_create(12, 999, 10, vec![], pk_from)
            .with_ticket_sequence(105);
        assert_eq!(params.sequence, 0);
        assert_eq!(params.ticket_count, Some(10));
        assert_eq!(params.ticket_sequence, Some(105));

        let mut tx = RippleTransaction::new(&params).unwrap();
        let unsigned_bytes = tx.to_bytes().unwrap();

        // Canonical UInt32 ordering: Sequence (4) < TicketCount (40 = 0x28) < TicketSequence (41 = 0x29)
        let expected_unsigned_hex = format!(
            "12000a240000000020280000000a20290000006968400000000000000c7321{}8114{}",
            hex::encode(pk_from),
            hex::encode(from_account),
        );
        assert_eq!(hex::encode(&unsigned_bytes), expected_unsigned_hex);

        let (sig, signed_bytes) = sign_tx(&mut tx, &sk_from);
        let decoded = RippleTransaction::from_bytes(&signed_bytes).unwrap();
        assert_eq!(decoded, tx);
        assert_eq!(
            decoded.params.transaction_type,
            RippleTransactionType::TicketCreate
        );
        assert_eq!(decoded.params.sequence, 0);
        assert_eq!(decoded.params.ticket_count, Some(10));
        assert_eq!(decoded.params.ticket_sequence, Some(105));
        assert_eq!(decoded.signature, Some(sig));
    }

    #[test]
    fn test_ticket_create_count_bounds() {
        let (sk_from, pk_from, _, to_account) = test_keys();

        // 0 must be rejected
        let zero_params = RippleTransactionParameters::new_ticket_create(12, 1, 0, vec![], pk_from);
        assert!(RippleTransaction::new(&zero_params).is_err());

        // 1 (MIN_TICKET_COUNT) must succeed and round-trip
        let min_params = RippleTransactionParameters::new_ticket_create(
            12,
            1,
            MIN_TICKET_COUNT,
            vec![],
            pk_from,
        );
        let mut min_tx = RippleTransaction::new(&min_params).unwrap();
        assert!(hex::encode(min_tx.to_bytes().unwrap()).contains("202800000001"));
        let (_, signed_min) = sign_tx(&mut min_tx, &sk_from);
        let decoded_min = RippleTransaction::from_bytes(&signed_min).unwrap();
        assert_eq!(decoded_min.params.ticket_count, Some(1));

        // 250 (MAX_TICKET_COUNT) must succeed and round-trip
        let max_params = RippleTransactionParameters::new_ticket_create(
            12,
            2,
            MAX_TICKET_COUNT,
            vec![],
            pk_from,
        );
        let mut max_tx = RippleTransaction::new(&max_params).unwrap();
        assert!(hex::encode(max_tx.to_bytes().unwrap()).contains("2028000000fa"));
        let (_, signed_max) = sign_tx(&mut max_tx, &sk_from);
        let decoded_max = RippleTransaction::from_bytes(&signed_max).unwrap();
        assert_eq!(decoded_max.params.ticket_count, Some(250));

        // 251 and u32::MAX must be rejected
        let over_params =
            RippleTransactionParameters::new_ticket_create(12, 3, 251, vec![], pk_from);
        assert!(RippleTransaction::new(&over_params).is_err());

        let u32_max_params =
            RippleTransactionParameters::new_ticket_create(12, 3, u32::MAX, vec![], pk_from);
        assert!(RippleTransaction::new(&u32_max_params).is_err());

        // TicketCreate with ticket_count = None must be rejected
        let mut none_count =
            RippleTransactionParameters::new_ticket_create(12, 3, 1, vec![], pk_from);
        none_count.ticket_count = None;
        assert!(RippleTransaction::new(&none_count).is_err());

        // Payment with ticket_count = Some(...) must be rejected
        let mut payment_with_count = RippleTransactionParameters::new_xrp_payment(
            to_account,
            12,
            10,
            0,
            1_000_000,
            vec![],
            pk_from,
        );
        payment_with_count.ticket_count = Some(5);
        assert!(RippleTransaction::new(&payment_with_count).is_err());

        // TrustSet with ticket_count = Some(...) must be rejected
        let rlusd_token = RippleToken::rlusd_mainnet(DEFAULT_TOKEN_DECIMALS).unwrap();
        let mut trust_with_count = RippleTransactionParameters::new_trust_set(
            12,
            10,
            1_000_000,
            rlusd_token,
            None,
            vec![],
            pk_from,
        );
        trust_with_count.ticket_count = Some(5);
        assert!(RippleTransaction::new(&trust_with_count).is_err());
    }

    #[test]
    fn test_xrp_payment_with_ticket_sequence_roundtrip() {
        let (sk_from, pk_from, from_account, to_account) = test_keys();

        let params = RippleTransactionParameters::new_xrp_payment(
            to_account,
            500_000,
            0,
            50,
            100_000_000,
            vec!["ticket-xrp".to_string()],
            pk_from,
        )
        .with_ticket_sequence(39_998_032);

        let mut tx = RippleTransaction::new(&params).unwrap();
        let unsigned_bytes = tx.to_bytes().unwrap();

        // Canonical order:
        // TransactionType (1,2) -> 12 0000
        // Sequence        (2,4) -> 24 00000000
        // DestinationTag  (2,14)-> 2e 00000032
        // TicketSequence  (2,41)-> 2029 02625250
        // Amount          (6,1) -> 61 4000000005f5e100
        // Fee             (6,8) -> 68 400000000007a120
        // SigningPubKey   (7,3) -> 73 21 <33B>
        // Account         (8,1) -> 81 14 <20B>
        // Destination     (8,3) -> 83 14 <20B>
        // Memos           (15,9)-> f9 ... f1
        let expected_unsigned_hex = format!(
            "12000024000000002e00000032202902625250614000000005f5e10068400000000007a1207321{}8114{}8314{}f9ea7c07{}7d0a{}e1f1",
            hex::encode(pk_from),
            hex::encode(from_account),
            hex::encode(to_account),
            hex::encode(b"payment"),
            hex::encode(b"ticket-xrp"),
        );
        assert_eq!(hex::encode(&unsigned_bytes), expected_unsigned_hex);

        let digest_a = tx.to_transaction_id().unwrap().txid;
        let (sig, signed_bytes) = sign_tx(&mut tx, &sk_from);
        let txid_a = tx.to_transaction_id().unwrap().txid;

        let decoded = RippleTransaction::from_bytes(&signed_bytes).unwrap();
        let decoded_str = RippleTransaction::from_str(&tx.to_string()).unwrap();
        assert_eq!(decoded, tx);
        assert_eq!(decoded_str, tx);
        assert_eq!(
            decoded.params.transaction_type,
            RippleTransactionType::Payment
        );
        assert_eq!(decoded.params.sequence, 0);
        assert_eq!(decoded.params.ticket_sequence, Some(39_998_032));
        assert_eq!(decoded.params.ticket_count, None);
        assert_eq!(decoded.params.destination, to_account);
        assert_eq!(decoded.params.destination_tag, 50);
        assert_eq!(decoded.params.amount, 100_000_000);
        assert_eq!(decoded.params.fee, 500_000);
        assert_eq!(decoded.params.memos, vec!["ticket-xrp".to_string()]);
        assert_eq!(decoded.signature, Some(sig));

        // A concurrent payment using a different TicketSequence produces distinct signing digest & txid
        let params_b = RippleTransactionParameters::new_xrp_payment(
            to_account,
            500_000,
            0,
            50,
            100_000_000,
            vec!["ticket-xrp".to_string()],
            pk_from,
        )
        .with_ticket_sequence(39_998_033);
        let mut tx_b = RippleTransaction::new(&params_b).unwrap();
        let digest_b = tx_b.to_transaction_id().unwrap().txid;
        assert_ne!(digest_a, digest_b);
        let _ = sign_tx(&mut tx_b, &sk_from);
        let txid_b = tx_b.to_transaction_id().unwrap().txid;
        assert_ne!(txid_a, txid_b);
    }

    #[test]
    fn test_issued_token_payment_with_ticket_sequence_roundtrip() {
        let (sk_from, pk_from, _, to_account) = test_keys();
        let rlusd_token = RippleToken::rlusd_mainnet(DEFAULT_TOKEN_DECIMALS).unwrap();
        let rlusd_amount = 25_750_000;

        let params = RippleTransactionParameters::new_issued_payment(
            to_account,
            12,
            0,
            42,
            (rlusd_token.clone(), rlusd_amount),
            vec!["ticket-rlusd".to_string()],
            pk_from,
        )
        .with_ticket_sequence(102);

        let mut tx = RippleTransaction::new(&params).unwrap();
        let unsigned_hex = hex::encode(tx.to_bytes().unwrap());
        assert!(unsigned_hex.starts_with("12000024000000002e0000002a202900000066"));

        let (sig, signed_bytes) = sign_tx(&mut tx, &sk_from);
        let decoded = RippleTransaction::from_bytes(&signed_bytes).unwrap();
        let decoded_str = RippleTransaction::from_str(&tx.to_string()).unwrap();
        assert_eq!(decoded, tx);
        assert_eq!(decoded_str, tx);
        assert_eq!(
            decoded.params.transaction_type,
            RippleTransactionType::Payment
        );
        assert_eq!(decoded.params.sequence, 0);
        assert_eq!(decoded.params.ticket_sequence, Some(102));
        assert_eq!(decoded.params.ticket_count, None);
        assert_eq!(decoded.params.token, Some(rlusd_token));
        assert_eq!(decoded.params.amount, rlusd_amount);
        assert_eq!(decoded.params.destination, to_account);
        assert_eq!(decoded.params.destination_tag, 42);
        assert_eq!(decoded.params.memos, vec!["ticket-rlusd".to_string()]);
        assert_eq!(decoded.signature, Some(sig));
    }

    #[test]
    fn test_trust_set_with_ticket_sequence_and_canonical_ordering() {
        let (sk_from, pk_from, from_account, _) = test_keys();
        let rlusd_token = RippleToken::rlusd_mainnet(DEFAULT_TOKEN_DECIMALS).unwrap();
        let limit_amount = 1_000_000_000_000_000;

        let mut params = RippleTransactionParameters::new_trust_set(
            12,
            101,
            limit_amount,
            rlusd_token.clone(),
            Some(trust_set_flags::TF_SET_NO_RIPPLE),
            vec![],
            pk_from,
        )
        .with_ticket_sequence(500);
        params.quality_in = Some(1_000_000_000);
        params.quality_out = Some(2_000_000_000);

        let mut tx = RippleTransaction::new(&params).unwrap();
        let unsigned_bytes = tx.to_bytes().unwrap();

        // Canonical order across all UInt32 fields on TrustSet:
        // TransactionType (1, 2)  = 20          -> 12 0014
        // Flags           (2, 2)  = 0x00020000  -> 22 00020000
        // Sequence        (2, 4)  = 0           -> 24 00000000
        // QualityIn       (2, 20) = 1000000000  -> 2014 3b9aca00
        // QualityOut      (2, 21) = 2000000000  -> 2015 77359400
        // TicketSequence  (2, 41) = 500         -> 2029 000001f4
        // LimitAmount     (6, 3)  = 48-byte IOU -> 63 <48B>
        // Fee             (6, 8)  = 12          -> 68 400000000000000c
        // SigningPubKey   (7, 3)  = 33B         -> 73 21 <33B>
        // Account         (8, 1)  = 20B         -> 81 14 <20B>
        let expected_limit = rlusd_token
            .to_issued_amount(limit_amount)
            .unwrap()
            .to_bytes();
        let expected_unsigned_hex = format!(
            "1200142200020000240000000020143b9aca002015773594002029000001f463{}68400000000000000c7321{}8114{}",
            hex::encode(expected_limit),
            hex::encode(pk_from),
            hex::encode(from_account),
        );
        assert_eq!(hex::encode(&unsigned_bytes), expected_unsigned_hex);

        let (sig, signed_bytes) = sign_tx(&mut tx, &sk_from);
        let decoded = RippleTransaction::from_bytes(&signed_bytes).unwrap();
        let decoded_str = RippleTransaction::from_str(&tx.to_string()).unwrap();
        assert_eq!(decoded, tx);
        assert_eq!(decoded_str, tx);
        assert_eq!(
            decoded.params.transaction_type,
            RippleTransactionType::TrustSet
        );
        assert_eq!(decoded.params.sequence, 0);
        assert_eq!(decoded.params.ticket_sequence, Some(500));
        assert_eq!(
            decoded.params.flags,
            Some(trust_set_flags::TF_SET_NO_RIPPLE)
        );
        assert_eq!(decoded.params.quality_in, Some(1_000_000_000));
        assert_eq!(decoded.params.quality_out, Some(2_000_000_000));
        assert_eq!(decoded.params.token, Some(rlusd_token));
        assert_eq!(decoded.params.amount, limit_amount);
        assert_eq!(decoded.signature, Some(sig));
    }

    #[test]
    fn test_ticket_sequence_validation_rejections() {
        let (_, pk_from, _, to_account) = test_keys();
        let rlusd_token = RippleToken::rlusd_mainnet(DEFAULT_TOKEN_DECIMALS).unwrap();

        // sequence != 0 with ticket_sequence = Some(ts) must be rejected on Payment
        let mut payment = RippleTransactionParameters::new_xrp_payment(
            to_account,
            12,
            10,
            0,
            1_000_000,
            vec![],
            pk_from,
        );
        payment.ticket_sequence = Some(25);
        let err = RippleTransaction::new(&payment).unwrap_err();
        assert!(matches!(
            err,
            TransactionError::Message(msg) if msg.contains("Sequence must be 0")
        ));

        // sequence != 0 with ticket_sequence = Some(ts) must be rejected on TrustSet
        let mut trust_set = RippleTransactionParameters::new_trust_set(
            12,
            10,
            1_000_000,
            rlusd_token,
            None,
            vec![],
            pk_from,
        );
        trust_set.ticket_sequence = Some(25);
        assert!(RippleTransaction::new(&trust_set).is_err());

        // sequence != 0 with ticket_sequence = Some(ts) must be rejected on TicketCreate
        let mut ticket_create =
            RippleTransactionParameters::new_ticket_create(12, 10, 5, vec![], pk_from);
        ticket_create.ticket_sequence = Some(25);
        assert!(RippleTransaction::new(&ticket_create).is_err());

        // ticket_sequence == Some(0) must be rejected even when sequence == 0
        let ts_zero = RippleTransactionParameters::new_xrp_payment(
            to_account,
            12,
            0,
            0,
            1_000_000,
            vec![],
            pk_from,
        )
        .with_ticket_sequence(0);
        let err = RippleTransaction::new(&ts_zero).unwrap_err();
        assert!(matches!(
            err,
            TransactionError::Message(msg) if msg.contains("TicketSequence must be greater than 0")
        ));

        // Mutating tx.params after construction must also be caught by to_bytes / to_transaction_id / sign
        let valid_params = RippleTransactionParameters::new_xrp_payment(
            to_account,
            12,
            0,
            0,
            1_000_000,
            vec![],
            pk_from,
        )
        .with_ticket_sequence(77);
        let mut tx = RippleTransaction::new(&valid_params).unwrap();
        tx.params.sequence = 1;
        assert!(tx.to_bytes().is_err());
        assert!(tx.to_transaction_id().is_err());
        assert!(tx.sign(vec![0u8; 64], 0).is_err());
        assert!(tx.signature.is_none());
    }

    #[test]
    fn test_from_bytes_rejects_malformed_ticket_blobs() {
        let (_, pk_from, from_account, to_account) = test_keys();

        let serialize_raw_members = |mut members: Vec<SerializedType>| -> Vec<u8> {
            let mut st = SerializedType::Object {
                field_value: 0,
                members: vec![],
            };
            for m in members.drain(..) {
                st.add(m).unwrap();
            }
            st.sort().unwrap();
            st.serialize().unwrap()
        };

        let base_common = |tx_type: u16| -> Vec<SerializedType> {
            vec![
                SerializedType::Uint16 {
                    field_value: 2,
                    value: tx_type,
                },
                SerializedType::Account {
                    field_value: 1,
                    account_id: from_account,
                },
                SerializedType::Amount {
                    field_value: 8,
                    value: AmountValue::Xrp(12 | 0x4000_0000_0000_0000),
                },
                SerializedType::Blob {
                    field_value: 3,
                    buffer: pk_from.to_vec(),
                },
            ]
        };

        // 1. Payment with non-zero Sequence AND TicketSequence
        let mut m = base_common(0);
        m.push(SerializedType::Uint32 {
            field_value: 4,
            value: 5,
        });
        m.push(SerializedType::Uint32 {
            field_value: 41,
            value: 10,
        });
        m.push(SerializedType::Account {
            field_value: 3,
            account_id: to_account,
        });
        m.push(SerializedType::Amount {
            field_value: 1,
            value: AmountValue::Xrp(1000 | 0x4000_0000_0000_0000),
        });
        assert!(RippleTransaction::from_bytes(&serialize_raw_members(m)).is_err());

        // 2. Payment with Sequence = 0 AND TicketSequence = 0
        let mut m = base_common(0);
        m.push(SerializedType::Uint32 {
            field_value: 4,
            value: 0,
        });
        m.push(SerializedType::Uint32 {
            field_value: 41,
            value: 0,
        });
        m.push(SerializedType::Account {
            field_value: 3,
            account_id: to_account,
        });
        m.push(SerializedType::Amount {
            field_value: 1,
            value: AmountValue::Xrp(1000 | 0x4000_0000_0000_0000),
        });
        assert!(RippleTransaction::from_bytes(&serialize_raw_members(m)).is_err());

        // 3. Payment with TicketSequence present but Sequence field omitted
        let mut m = base_common(0);
        m.push(SerializedType::Uint32 {
            field_value: 41,
            value: 10,
        });
        m.push(SerializedType::Account {
            field_value: 3,
            account_id: to_account,
        });
        m.push(SerializedType::Amount {
            field_value: 1,
            value: AmountValue::Xrp(1000 | 0x4000_0000_0000_0000),
        });
        let err = RippleTransaction::from_bytes(&serialize_raw_members(m)).unwrap_err();
        assert!(matches!(
            err,
            TransactionError::Message(msg) if msg.contains("Missing required Sequence")
        ));

        // 4. TicketCreate with TicketCount = 0
        let mut m = base_common(10);
        m.push(SerializedType::Uint32 {
            field_value: 4,
            value: 1,
        });
        m.push(SerializedType::Uint32 {
            field_value: 40,
            value: 0,
        });
        assert!(RippleTransaction::from_bytes(&serialize_raw_members(m)).is_err());

        // 5. TicketCreate with TicketCount = 251
        let mut m = base_common(10);
        m.push(SerializedType::Uint32 {
            field_value: 4,
            value: 1,
        });
        m.push(SerializedType::Uint32 {
            field_value: 40,
            value: 251,
        });
        assert!(RippleTransaction::from_bytes(&serialize_raw_members(m)).is_err());

        // 6. TicketCreate missing TicketCount
        let mut m = base_common(10);
        m.push(SerializedType::Uint32 {
            field_value: 4,
            value: 1,
        });
        assert!(RippleTransaction::from_bytes(&serialize_raw_members(m)).is_err());

        // 7. Payment containing TicketCount
        let mut m = base_common(0);
        m.push(SerializedType::Uint32 {
            field_value: 4,
            value: 1,
        });
        m.push(SerializedType::Uint32 {
            field_value: 40,
            value: 5,
        });
        m.push(SerializedType::Account {
            field_value: 3,
            account_id: to_account,
        });
        m.push(SerializedType::Amount {
            field_value: 1,
            value: AmountValue::Xrp(1000 | 0x4000_0000_0000_0000),
        });
        assert!(RippleTransaction::from_bytes(&serialize_raw_members(m)).is_err());
    }

    #[test]
    fn test_backwards_compatible_standard_transactions_omit_ticket_fields() {
        let (_, pk_from, _, to_account) = test_keys();
        let rlusd_token = RippleToken::rlusd_mainnet(DEFAULT_TOKEN_DECIMALS).unwrap();

        let xrp_params = RippleTransactionParameters::new_xrp_payment(
            to_account,
            12,
            42,
            7,
            1_000_000,
            vec![],
            pk_from,
        );
        let xrp_tx = RippleTransaction::new(&xrp_params).unwrap();
        let xrp_hex = hex::encode(xrp_tx.to_bytes().unwrap());
        // Header section before Amount(61) is only TransactionType(12) + Sequence(24) + DestinationTag(2e)
        assert!(xrp_hex.starts_with("120000240000002a2e0000000761"));
        let xrp_decoded = RippleTransaction::from_str(&xrp_hex).unwrap();
        assert_eq!(xrp_decoded.params.ticket_count, None);
        assert_eq!(xrp_decoded.params.ticket_sequence, None);

        let token_params = RippleTransactionParameters::new_issued_payment(
            to_account,
            12,
            43,
            8,
            (rlusd_token.clone(), 5_000_000),
            vec![],
            pk_from,
        );
        let token_tx = RippleTransaction::new(&token_params).unwrap();
        let token_hex = hex::encode(token_tx.to_bytes().unwrap());
        assert!(token_hex.starts_with("120000240000002b2e0000000861"));
        let token_decoded = RippleTransaction::from_str(&token_hex).unwrap();
        assert_eq!(token_decoded.params.ticket_count, None);
        assert_eq!(token_decoded.params.ticket_sequence, None);

        let trust_params = RippleTransactionParameters::new_trust_set(
            12,
            44,
            1_000_000_000,
            rlusd_token,
            None,
            vec![],
            pk_from,
        );
        let trust_tx = RippleTransaction::new(&trust_params).unwrap();
        let trust_hex = hex::encode(trust_tx.to_bytes().unwrap());
        // Header section before LimitAmount(63) is only TransactionType(12) + Sequence(24)
        assert!(trust_hex.starts_with("120014240000002c63"));
        let trust_decoded = RippleTransaction::from_str(&trust_hex).unwrap();
        assert_eq!(trust_decoded.params.ticket_count, None);
        assert_eq!(trust_decoded.params.ticket_sequence, None);
    }

    #[test]
    #[ignore]
    fn test_live_testnet_official_rlusd_trustset_and_payment() {
        use std::process::Command;

        // Two holder accounts on XRPL Testnet that transact OFFICIAL Testnet RLUSD
        // (issuer: `rQhWct2fv4Vc4KRjRgMrxa8xPN9Zx9iLKV`).
        let sk_holder_a = SecretKey::parse(&[0x51u8; 32]).unwrap();
        let sk_holder_b = SecretKey::parse(&[0x52u8; 32]).unwrap();

        let pk_holder_a = RipplePublicKey::from_secret_key(&sk_holder_a);
        let pk_holder_b = RipplePublicKey::from_secret_key(&sk_holder_b);

        let addr_holder_a = pk_holder_a.to_address(&RippleFormat::Standard).unwrap();
        let addr_holder_b = pk_holder_b.to_address(&RippleFormat::Standard).unwrap();

        println!("Official RLUSD Testnet Issuer: {}", RLUSD_TESTNET_ISSUER);
        println!("Holder A Address: {}", addr_holder_a);
        println!("Holder B Address: {}", addr_holder_b);

        let get_account_info = |addr: &RippleAddress| -> String {
            let body = format!(
                r#"{{"method":"account_info","params":[{{"account":"{}","ledger_index":"validated"}}]}}"#,
                addr
            );
            let out = Command::new("curl")
                .args([
                    "-s",
                    "-X",
                    "POST",
                    "https://s.altnet.rippletest.net:51234/",
                    "-H",
                    "Content-Type: application/json",
                    "-d",
                    &body,
                ])
                .output()
                .expect("Failed to call account_info");
            String::from_utf8_lossy(&out.stdout).to_string()
        };

        // Fund Holder A and Holder B via XRPL Testnet Faucet if not yet funded
        let mut funded_any = false;
        for addr in [&addr_holder_a, &addr_holder_b] {
            let info = get_account_info(addr);
            if !info.contains("\"Sequence\":") {
                let body = format!(r#"{{"destination":"{}"}}"#, addr);
                let out = Command::new("curl")
                    .args([
                        "-s",
                        "-X",
                        "POST",
                        "https://faucet.altnet.rippletest.net/accounts",
                        "-H",
                        "Content-Type: application/json",
                        "-d",
                        &body,
                    ])
                    .output()
                    .expect("Failed to call testnet faucet");
                println!(
                    "Faucet response for {}: {}",
                    addr,
                    String::from_utf8_lossy(&out.stdout)
                );
                funded_any = true;
            }
        }

        if funded_any {
            std::thread::sleep(std::time::Duration::from_secs(7));
        }

        let get_sequence = |addr: &RippleAddress| -> u32 {
            let resp = get_account_info(addr);
            let marker = "\"Sequence\":";
            let idx = resp
                .find(marker)
                .expect("Sequence field not found in account_info")
                + marker.len();
            let rest = &resp[idx..];
            let end = rest.find([',', '}']).unwrap();
            rest[..end].trim().parse::<u32>().unwrap()
        };

        let submit_blob = |tx_blob: &str| -> String {
            let body = format!(
                r#"{{"method":"submit","params":[{{"tx_blob":"{}"}}]}}"#,
                tx_blob
            );
            let out = Command::new("curl")
                .args([
                    "-s",
                    "-X",
                    "POST",
                    "https://s.altnet.rippletest.net:51234/",
                    "-H",
                    "Content-Type: application/json",
                    "-d",
                    &body,
                ])
                .output()
                .expect("Failed to submit tx_blob");
            String::from_utf8_lossy(&out.stdout).to_string()
        };

        let get_account_lines = |addr: &RippleAddress| -> String {
            let lines_body = format!(
                r#"{{"method":"account_lines","params":[{{"account":"{}","ledger_index":"validated"}}]}}"#,
                addr
            );
            let lines_out = Command::new("curl")
                .args([
                    "-s",
                    "-X",
                    "POST",
                    "https://s.altnet.rippletest.net:51234/",
                    "-H",
                    "Content-Type: application/json",
                    "-d",
                    &lines_body,
                ])
                .output()
                .expect("Failed to call account_lines");
            String::from_utf8_lossy(&lines_out.stdout).to_string()
        };

        let mut seq_a = get_sequence(&addr_holder_a);
        let mut seq_b = get_sequence(&addr_holder_b);

        let rlusd_token = RippleToken::rlusd_testnet(DEFAULT_TOKEN_DECIMALS).unwrap();

        // Step 1: Both Holder A and Holder B establish a TrustSet to the official RLUSD Testnet issuer (`rQhWct2fv4Vc4KRjRgMrxa8xPN9Zx9iLKV`)
        // 1,000,000 RLUSD with 6 decimals = 1_000_000_000_000 smallest units
        let official_limit = 1_000_000_000_000;
        let initial_lines_a = get_account_lines(&addr_holder_a);
        let initial_lines_b = get_account_lines(&addr_holder_b);
        println!(
            "Initial lines Holder A ({}): {}",
            addr_holder_a, initial_lines_a
        );
        println!(
            "Initial lines Holder B ({}): {}",
            addr_holder_b, initial_lines_b
        );

        if !initial_lines_a.contains(RLUSD_TESTNET_ISSUER) {
            for (label, addr, sk, pk, seq) in [
                (
                    "Holder A",
                    &addr_holder_a,
                    &sk_holder_a,
                    &pk_holder_a,
                    seq_a,
                ),
                (
                    "Holder B",
                    &addr_holder_b,
                    &sk_holder_b,
                    &pk_holder_b,
                    seq_b,
                ),
            ] {
                let trust_params = RippleTransactionParameters::new_trust_set(
                    12,
                    seq,
                    official_limit,
                    rlusd_token.clone(),
                    Some(trust_set_flags::TF_SET_NO_RIPPLE),
                    vec!["official-rlusd-trustset".to_string()],
                    pk.serialize().try_into().unwrap(),
                );
                let mut trust_tx = RippleTransaction::new(&trust_params).unwrap();
                let digest = trust_tx.to_transaction_id().unwrap().txid;
                let sig = libsecp256k1::sign(&Message::parse_slice(&digest).unwrap(), sk)
                    .0
                    .serialize()
                    .to_vec();
                let blob = hex::encode(trust_tx.sign(sig, 0).unwrap()).to_uppercase();
                let txid = trust_tx.to_transaction_id().unwrap().to_string();
                let resp = submit_blob(&blob);
                println!(
                    "{} ({}) TrustSet txid={} response: {}",
                    label, addr, txid, resp
                );
                assert!(
                    resp.contains("\"engine_result\":\"tesSUCCESS\""),
                    "{} TrustSet failed: {}",
                    label,
                    resp
                );
            }
            seq_a += 1;
            seq_b += 1;

            std::thread::sleep(std::time::Duration::from_secs(6));

            // Step 2: Holder A acquires official Testnet RLUSD from the XRPL Testnet DEX/AMM
            // 100 RLUSD with 6 decimals = 100_000_000 smallest units
            let acquire_amount = 100_000_000;
            let mut acquire_params = RippleTransactionParameters::new_issued_payment(
                addr_holder_a.to_hash160().unwrap(),
                12,
                seq_a,
                100,
                (rlusd_token.clone(), acquire_amount),
                vec!["acquire-official-rlusd".to_string()],
                pk_holder_a.serialize().try_into().unwrap(),
            );
            acquire_params.send_max = Some(RippleAmount::Xrp(25_000_000));
            acquire_params.flags = Some(0x0002_0000); // tfPartialPayment

            let mut acquire_tx = RippleTransaction::new(&acquire_params).unwrap();
            let acquire_digest = acquire_tx.to_transaction_id().unwrap().txid;
            let acquire_sig = libsecp256k1::sign(
                &Message::parse_slice(&acquire_digest).unwrap(),
                &sk_holder_a,
            )
            .0
            .serialize()
            .to_vec();
            let acquire_blob = hex::encode(acquire_tx.sign(acquire_sig, 0).unwrap()).to_uppercase();
            let acquire_txid = acquire_tx.to_transaction_id().unwrap().to_string();
            let acquire_resp = submit_blob(&acquire_blob);
            println!(
                "Holder A DEX Acquire Official RLUSD txid={} response: {}",
                acquire_txid, acquire_resp
            );
            assert!(
                acquire_resp.contains("\"engine_result\":\"tesSUCCESS\""),
                "Acquire official RLUSD failed: {}",
                acquire_resp
            );
            seq_a += 1;

            std::thread::sleep(std::time::Duration::from_secs(6));

            // Step 3: Holder A transfers 1 official Testnet RLUSD (1_000_000 smallest units) to Holder B
            let transfer_amount = 1_000_000;
            let transfer_params = RippleTransactionParameters::new_issued_payment(
                addr_holder_b.to_hash160().unwrap(),
                12,
                seq_a,
                200,
                (rlusd_token.clone(), transfer_amount),
                vec!["official-rlusd-transfer".to_string()],
                pk_holder_a.serialize().try_into().unwrap(),
            );
            let mut transfer_tx = RippleTransaction::new(&transfer_params).unwrap();
            let transfer_digest = transfer_tx.to_transaction_id().unwrap().txid;
            let transfer_sig = libsecp256k1::sign(
                &Message::parse_slice(&transfer_digest).unwrap(),
                &sk_holder_a,
            )
            .0
            .serialize()
            .to_vec();
            let transfer_blob =
                hex::encode(transfer_tx.sign(transfer_sig, 0).unwrap()).to_uppercase();
            let transfer_txid = transfer_tx.to_transaction_id().unwrap().to_string();
            let transfer_resp = submit_blob(&transfer_blob);
            println!(
                "Official RLUSD Payment (Holder A -> Holder B) txid={} response: {}",
                transfer_txid, transfer_resp
            );
            assert!(
                transfer_resp.contains("\"engine_result\":\"tesSUCCESS\""),
                "Official RLUSD transfer failed: {}",
                transfer_resp
            );

            std::thread::sleep(std::time::Duration::from_secs(6));
        }

        // Step 4: Holder B (`rEHw8JLaSF7EhwtdLcimWe9JQRxt6bgDq6`) transfers 0.5 official RLUSD
        // (500_000 smallest units with 6 decimals) back to Holder A (`rJYemKok5Na5MBDWnJVALjYBDH5FZdCVsZ`)
        let return_amount = 500_000;
        let return_params = RippleTransactionParameters::new_issued_payment(
            addr_holder_a.to_hash160().unwrap(),
            12,
            seq_b,
            300,
            (rlusd_token, return_amount),
            vec!["official-rlusd-return-0.5".to_string()],
            pk_holder_b.serialize().try_into().unwrap(),
        );
        let mut return_tx = RippleTransaction::new(&return_params).unwrap();
        let return_digest = return_tx.to_transaction_id().unwrap().txid;
        let return_sig =
            libsecp256k1::sign(&Message::parse_slice(&return_digest).unwrap(), &sk_holder_b)
                .0
                .serialize()
                .to_vec();
        let return_blob = hex::encode(return_tx.sign(return_sig, 0).unwrap()).to_uppercase();
        let return_txid = return_tx.to_transaction_id().unwrap().to_string();
        let return_resp = submit_blob(&return_blob);
        println!(
            "Official RLUSD Payment (Holder B -> Holder A, 0.5 RLUSD) txid={} response: {}",
            return_txid, return_resp
        );
        assert!(
            return_resp.contains("\"engine_result\":\"tesSUCCESS\""),
            "Official RLUSD 0.5 return transfer failed: {}",
            return_resp
        );

        std::thread::sleep(std::time::Duration::from_secs(7));

        let lines_a = get_account_lines(&addr_holder_a);
        let lines_b = get_account_lines(&addr_holder_b);
        println!(
            "Validated account_lines for Holder A ({}): {}",
            addr_holder_a, lines_a
        );
        println!(
            "Validated account_lines for Holder B ({}): {}",
            addr_holder_b, lines_b
        );
    }

    #[test]
    #[ignore]
    fn test_live_testnet_ticket_create_and_concurrent_payments() {
        use anychain_core::crypto::sha256;
        use std::process::Command;
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        const RPC_URLS: [&str; 2] = [
            "https://s.altnet.rippletest.net:51234/",
            "https://testnet.xrpl-labs.com/",
        ];
        const FAUCET_URLS: [&str; 1] = ["https://faucet.altnet.rippletest.net/accounts"];
        const FEE_DROPS: u32 = 100;

        let find_json_value_start = |json: &str, key: &str| -> Option<usize> {
            let needle = format!("\"{}\"", key);
            let mut search_from = 0;
            while let Some(rel_idx) = json[search_from..].find(&needle) {
                let after_key = search_from + rel_idx + needle.len();
                let rest = &json[after_key..];
                let trimmed = rest.trim_start();
                if let Some(after_colon) = trimmed.strip_prefix(':') {
                    let val = after_colon.trim_start();
                    let offset = json.len() - val.len();
                    return Some(offset);
                }
                search_from = after_key;
            }
            None
        };

        let extract_json_str = |json: &str, key: &str| -> Option<String> {
            let start = find_json_value_start(json, key)?;
            let rest = json[start..].strip_prefix('"')?;
            let end = rest.find('"')?;
            Some(rest[..end].to_string())
        };

        let extract_json_u64 = |json: &str, key: &str| -> Option<u64> {
            let start = find_json_value_start(json, key)?;
            let val_str = &json[start..];
            let digits_len = val_str.bytes().take_while(|b| b.is_ascii_digit()).count();
            if digits_len == 0 {
                return None;
            }
            val_str[..digits_len].parse::<u64>().ok()
        };

        let extract_json_bool = |json: &str, key: &str| -> Option<bool> {
            let start = find_json_value_start(json, key)?;
            let val_str = &json[start..];
            if val_str.starts_with("true") {
                Some(true)
            } else if val_str.starts_with("false") {
                Some(false)
            } else {
                None
            }
        };

        let extract_all_json_u32 = |json: &str, key: &str| -> Vec<u32> {
            let needle = format!("\"{}\"", key);
            let mut results = Vec::new();
            let mut search_from = 0;
            while let Some(rel_idx) = json[search_from..].find(&needle) {
                let after_key = search_from + rel_idx + needle.len();
                let trimmed = json[after_key..].trim_start();
                if let Some(after_colon) = trimmed.strip_prefix(':') {
                    let val_str = after_colon.trim_start();
                    let digits_len = val_str.bytes().take_while(|b| b.is_ascii_digit()).count();
                    if digits_len > 0 {
                        if let Ok(v) = val_str[..digits_len].parse::<u32>() {
                            results.push(v);
                        }
                    }
                }
                search_from = after_key;
            }
            results
        };

        let post_json_with_retry = |urls: &[&str], body: &str| -> String {
            let mut last_err = String::new();
            for attempt in 1..=5 {
                for url in urls {
                    let out = Command::new("curl")
                        .args([
                            "-4",
                            "-sS",
                            "--connect-timeout",
                            "10",
                            "-m",
                            "30",
                            "-X",
                            "POST",
                            url,
                            "-H",
                            "Content-Type: application/json",
                            "-d",
                            body,
                        ])
                        .output()
                        .expect("Failed to execute curl");
                    if out.status.success() {
                        let resp = String::from_utf8_lossy(&out.stdout).to_string();
                        if resp.trim_start().starts_with('{') {
                            return resp;
                        }
                        last_err = format!(
                            "POST {} returned non-JSON response (attempt {}): {}",
                            url, attempt, resp
                        );
                    } else {
                        last_err = format!(
                            "curl POST {} failed (attempt {}, status={}): {}",
                            url,
                            attempt,
                            out.status,
                            String::from_utf8_lossy(&out.stderr).trim()
                        );
                    }
                }
                if attempt < 5 {
                    eprintln!("Retrying HTTP POST after transient error: {}", last_err);
                    std::thread::sleep(Duration::from_secs(2));
                }
            }
            panic!("All HTTP POST attempts failed: {}", last_err);
        };

        let get_account_info = |addr: &RippleAddress| -> String {
            let body = format!(
                r#"{{"method":"account_info","params":[{{"account":"{}","ledger_index":"validated"}}]}}"#,
                addr
            );
            post_json_with_retry(&RPC_URLS, &body)
        };

        let get_ticket_objects = |addr: &RippleAddress| -> String {
            let body = format!(
                r#"{{"method":"account_objects","params":[{{"account":"{}","type":"ticket","ledger_index":"validated"}}]}}"#,
                addr
            );
            post_json_with_retry(&RPC_URLS, &body)
        };

        let submit_blob = |tx_blob: &str| -> String {
            let body = format!(
                r#"{{"method":"submit","params":[{{"tx_blob":"{}"}}]}}"#,
                tx_blob
            );
            post_json_with_retry(&RPC_URLS, &body)
        };

        let get_tx = |txid: &str| -> String {
            let body = format!(
                r#"{{"method":"tx","params":[{{"transaction":"{}","binary":false}}]}}"#,
                txid
            );
            post_json_with_retry(&RPC_URLS, &body)
        };

        let wait_for_account_info = |label: &str,
                                     addr: &RippleAddress,
                                     min_ledger: u64|
         -> (u32, u64, u64) {
            for _ in 0..35 {
                let resp = get_account_info(addr);
                let status_ok = extract_json_str(&resp, "status").as_deref() == Some("success");
                let validated = extract_json_bool(&resp, "validated") == Some(true);
                let ledger_index = extract_json_u64(&resp, "ledger_index");
                let seq = extract_json_u64(&resp, "Sequence").and_then(|v| u32::try_from(v).ok());
                let bal = extract_json_str(&resp, "Balance").and_then(|s| s.parse::<u64>().ok());
                if status_ok && validated {
                    if let (Some(seq), Some(bal), Some(li)) = (seq, bal, ledger_index) {
                        if li >= min_ledger && bal > 0 {
                            return (seq, bal, li);
                        }
                    }
                }
                std::thread::sleep(Duration::from_secs(2));
            }
            panic!(
                "Timed out waiting for validated account_info for {} ({}) at ledger >= {}",
                label, addr, min_ledger
            );
        };

        let wait_for_tickets = |addr: &RippleAddress, min_ledger: u64| -> (Vec<u32>, u64) {
            for _ in 0..25 {
                let resp = get_ticket_objects(addr);
                let status_ok = extract_json_str(&resp, "status").as_deref() == Some("success");
                let validated = extract_json_bool(&resp, "validated") == Some(true);
                let ledger_index = extract_json_u64(&resp, "ledger_index");
                if status_ok && validated {
                    if let Some(li) = ledger_index {
                        if li >= min_ledger {
                            let mut tickets = extract_all_json_u32(&resp, "TicketSequence");
                            tickets.sort_unstable();
                            return (tickets, li);
                        }
                    }
                }
                std::thread::sleep(Duration::from_secs(2));
            }
            panic!(
                "Timed out waiting for validated account_objects(ticket) for {} at ledger >= {}",
                addr, min_ledger
            );
        };

        let wait_for_tx_validated = |label: &str, txid: &str| -> u64 {
            for _ in 0..35 {
                let resp = get_tx(txid);
                if extract_json_bool(&resp, "validated") == Some(true) {
                    let tx_result = extract_json_str(&resp, "TransactionResult");
                    assert_eq!(
                        tx_result.as_deref(),
                        Some("tesSUCCESS"),
                        "{} txid={} validated with unexpected result: {}",
                        label,
                        txid,
                        resp
                    );
                    let ledger_index = extract_json_u64(&resp, "ledger_index")
                        .or_else(|| extract_json_u64(&resp, "inLedger"))
                        .unwrap_or_else(|| {
                            panic!(
                                "Missing ledger_index in validated tx response for {}: {}",
                                txid, resp
                            )
                        });
                    return ledger_index;
                }
                std::thread::sleep(Duration::from_secs(2));
            }
            panic!("Timed out waiting for {} txid={} to validate", label, txid);
        };

        // Generate 2 fresh ephemeral secp256k1 accounts (never log private keys or seeds).
        let derive_ephemeral_key = |domain: &[u8]| -> (SecretKey, [u8; 33], RippleAddress) {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("System clock before UNIX_EPOCH")
                .as_nanos();
            let pid = std::process::id();
            let mut nonce: u64 = 0;
            loop {
                let mut preimage = Vec::with_capacity(domain.len() + 16 + 4 + 8);
                preimage.extend_from_slice(domain);
                preimage.extend_from_slice(&nanos.to_be_bytes());
                preimage.extend_from_slice(&pid.to_be_bytes());
                preimage.extend_from_slice(&nonce.to_be_bytes());
                let seed = sha256(&preimage);
                if let Ok(sk) = SecretKey::parse(&seed) {
                    let pk = RipplePublicKey::from_secret_key(&sk);
                    let addr = pk.to_address(&RippleFormat::Standard).unwrap();
                    let pk_bytes: [u8; 33] = pk.serialize().try_into().unwrap();
                    return (sk, pk_bytes, addr);
                }
                nonce += 1;
            }
        };

        let (sk_sender, pk_sender, addr_sender) =
            derive_ephemeral_key(b"anychain-ripple-testnet-ticket-sender-v1");
        let (_sk_receiver, _pk_receiver, addr_receiver) =
            derive_ephemeral_key(b"anychain-ripple-testnet-ticket-receiver-v1");
        let receiver_hash160 = addr_receiver.to_hash160().unwrap();

        println!("Sender Address:   {}", addr_sender);
        println!("Receiver Address: {}", addr_receiver);

        // Fund both fresh accounts via XRPL Testnet Faucet (with retries on transient errors).
        for (label, addr) in [("sender", &addr_sender), ("receiver", &addr_receiver)] {
            let body = format!(r#"{{"destination":"{}"}}"#, addr);
            let mut last_resp = String::new();
            let mut funded = false;
            for attempt in 1..=5 {
                let faucet_resp = post_json_with_retry(&FAUCET_URLS, &body);
                if !faucet_resp.contains("\"error\"") {
                    println!("Requested faucet funding for {} ({})", label, addr);
                    funded = true;
                    break;
                }
                last_resp = faucet_resp;
                if attempt < 5 {
                    eprintln!(
                        "Faucet returned error for {} (attempt {}), retrying: {}",
                        label, attempt, last_resp
                    );
                    std::thread::sleep(Duration::from_secs(2));
                }
            }
            assert!(
                funded,
                "Faucet funding failed for {} ({}) after retries: {}",
                label, addr, last_resp
            );
        }

        let (seq_before, sender_bal_before, _) = wait_for_account_info("sender", &addr_sender, 0);
        let (receiver_seq_before, receiver_bal_before, _) =
            wait_for_account_info("receiver", &addr_receiver, 0);
        println!(
            "Initial sender:   Sequence={}, Balance={} drops",
            seq_before, sender_bal_before
        );
        println!(
            "Initial receiver: Sequence={}, Balance={} drops",
            receiver_seq_before, receiver_bal_before
        );

        // Step A: TicketCreate (N = 3 tickets)
        let ticket_create_params = RippleTransactionParameters::new_ticket_create(
            FEE_DROPS,
            seq_before,
            3,
            vec!["anychain-ticket-create".to_string()],
            pk_sender,
        );
        let mut ticket_create_tx = RippleTransaction::new(&ticket_create_params).unwrap();
        let (_, ticket_create_signed_bytes) = sign_tx(&mut ticket_create_tx, &sk_sender);
        let ticket_create_decoded =
            RippleTransaction::from_bytes(&ticket_create_signed_bytes).unwrap();
        assert_eq!(ticket_create_decoded, ticket_create_tx);
        assert_eq!(
            ticket_create_decoded.params.transaction_type,
            RippleTransactionType::TicketCreate
        );
        assert_eq!(ticket_create_decoded.params.sequence, seq_before);
        assert_eq!(ticket_create_decoded.params.ticket_count, Some(3));
        assert_eq!(ticket_create_decoded.params.ticket_sequence, None);

        let ticket_create_blob = hex::encode(&ticket_create_signed_bytes).to_uppercase();
        let ticket_create_txid = ticket_create_tx.to_transaction_id().unwrap().to_string();
        let ticket_create_submit_resp = submit_blob(&ticket_create_blob);
        let ticket_create_engine = extract_json_str(&ticket_create_submit_resp, "engine_result");
        println!(
            "Step A TicketCreate submit txid={} engine_result={:?}",
            ticket_create_txid, ticket_create_engine
        );
        assert!(
            matches!(
                ticket_create_engine.as_deref(),
                Some("tesSUCCESS") | Some("terQUEUED")
            ),
            "TicketCreate submit failed: {}",
            ticket_create_submit_resp
        );

        let ticket_create_ledger = wait_for_tx_validated("TicketCreate", &ticket_create_txid);
        println!(
            "Step A TicketCreate validated: txid={} ledger={}",
            ticket_create_txid, ticket_create_ledger
        );

        let expected_seq_after_create = seq_before + 4;
        let expected_tickets = vec![seq_before + 1, seq_before + 2, seq_before + 3];

        let (seq_after_create, _, _) =
            wait_for_account_info("sender", &addr_sender, ticket_create_ledger);
        assert_eq!(
            seq_after_create, expected_seq_after_create,
            "Sender Sequence should advance by N+1 (3+1=4) after TicketCreate"
        );

        let (created_tickets, tickets_ledger) =
            wait_for_tickets(&addr_sender, ticket_create_ledger);
        println!(
            "Step A verified: sender Sequence={}, tickets={:?} (ledger={})",
            seq_after_create, created_tickets, tickets_ledger
        );
        assert_eq!(
            created_tickets, expected_tickets,
            "account_objects(type=ticket) must contain [seq_before+1, seq_before+2, seq_before+3]"
        );

        // Step B: Build & sign 3 native XRP payments OUT OF ORDER using the 3 tickets
        let payment_specs = [
            (seq_before + 3, 1_000_000u64, 301u32),
            (seq_before + 1, 1_500_000u64, 302u32),
            (seq_before + 2, 2_000_000u64, 303u32),
        ];

        let mut prepared_payments = Vec::with_capacity(payment_specs.len());
        for (ticket_seq, amount, tag) in payment_specs {
            let params = RippleTransactionParameters::new_xrp_payment(
                receiver_hash160,
                FEE_DROPS,
                0,
                tag,
                amount,
                vec![format!("anychain-ticket-payment-{}", tag)],
                pk_sender,
            )
            .with_ticket_sequence(ticket_seq);

            let mut tx = RippleTransaction::new(&params).unwrap();
            let (_, signed_bytes) = sign_tx(&mut tx, &sk_sender);
            let decoded = RippleTransaction::from_bytes(&signed_bytes).unwrap();
            assert_eq!(decoded, tx);
            assert_eq!(decoded.params.sequence, 0);
            assert_eq!(decoded.params.ticket_sequence, Some(ticket_seq));
            assert_eq!(decoded.params.destination_tag, tag);
            assert_eq!(decoded.params.amount, amount);

            let blob = hex::encode(&signed_bytes).to_uppercase();
            let txid = tx.to_transaction_id().unwrap().to_string();
            prepared_payments.push((ticket_seq, amount, tag, txid, blob));
        }

        // Submit ALL 3 payments back-to-back WITHOUT sleeping between them.
        for (ticket_seq, amount, tag, txid, blob) in &prepared_payments {
            let resp = submit_blob(blob);
            let engine = extract_json_str(&resp, "engine_result");
            println!(
                "Step B submit Payment ticket={} amount={} tag={} txid={} engine_result={:?}",
                ticket_seq, amount, tag, txid, engine
            );
            assert!(
                matches!(engine.as_deref(), Some("tesSUCCESS") | Some("terQUEUED")),
                "TicketSequence={} payment submit failed: {}",
                ticket_seq,
                resp
            );
        }

        // Poll tx RPC until all 3 payments are validated with tesSUCCESS.
        let mut max_payment_ledger = ticket_create_ledger;
        for (ticket_seq, amount, tag, txid, _) in &prepared_payments {
            let label = format!("Payment(ticket={}, tag={})", ticket_seq, tag);
            let ledger = wait_for_tx_validated(&label, txid);
            println!(
                "Step B validated: ticket={} amount={} tag={} txid={} ledger={}",
                ticket_seq, amount, tag, txid, ledger
            );
            if ledger > max_payment_ledger {
                max_payment_ledger = ledger;
            }
        }

        // Step C: Post-state verification
        let (seq_after_payments, sender_bal_after, sender_final_ledger) =
            wait_for_account_info("sender", &addr_sender, max_payment_ledger);
        let (_, receiver_bal_after, receiver_final_ledger) =
            wait_for_account_info("receiver", &addr_receiver, max_payment_ledger);
        let (remaining_tickets, final_tickets_ledger) =
            wait_for_tickets(&addr_sender, max_payment_ledger);

        println!(
            "Step C final sender (ledger={}):   Sequence={}, Balance={} drops",
            sender_final_ledger, seq_after_payments, sender_bal_after
        );
        println!(
            "Step C final receiver (ledger={}): Balance={} drops (delta=+{} drops)",
            receiver_final_ledger,
            receiver_bal_after,
            receiver_bal_after.saturating_sub(receiver_bal_before)
        );
        println!(
            "Step C remaining tickets (ledger={}): {:?}",
            final_tickets_ledger, remaining_tickets
        );

        assert_eq!(
            seq_after_payments, expected_seq_after_create,
            "Sender Sequence must remain unchanged after TicketSequence payments"
        );
        assert_eq!(
            receiver_bal_after,
            receiver_bal_before + 4_500_000,
            "Receiver balance must increase by exactly 4_500_000 drops (4.5 XRP)"
        );
        for used_ticket in &expected_tickets {
            assert!(
                !remaining_tickets.contains(used_ticket),
                "Consumed ticket {} should no longer exist in account_objects",
                used_ticket
            );
        }
    }

    #[test]
    fn test_p0_1_deserialize_len_vl_offsets() {
        for len in [0u32, 1, 192, 193, 194, 200, 12480, 12481, 13000, 918744] {
            let encoded = serialize_len(len).unwrap();
            let mut slice = encoded.as_slice();

            let decoded = deserialize_len(&mut slice)
                .unwrap_or_else(|err| panic!("failed to deserialize VL length {}: {:?}", len, err));

            assert_eq!(
                decoded, len,
                "VL length roundtrip failed for {} (encoded as {:02x?})",
                len, encoded
            );
            assert!(
                slice.is_empty(),
                "deserialize_len left {} trailing bytes for length {}",
                slice.len(),
                len
            );
        }
    }

    #[test]
    fn test_p0_1_deserialize_len_rejects_invalid() {
        // 255 is not a valid VL length prefix.
        let mut slice = &[255u8, 0, 0][..];
        assert!(
            deserialize_len(&mut slice).is_err(),
            "VL length prefix 255 must be rejected"
        );

        // Three-byte encoded length above 918744 must be rejected.
        let mut slice = &[254u8, 255, 255][..];
        assert!(
            deserialize_len(&mut slice).is_err(),
            "VL length above 918744 must be rejected"
        );

        // Truncated variable-length encodings must be rejected.
        let mut slice = &[193u8][..];
        assert!(
            deserialize_len(&mut slice).is_err(),
            "truncated two-byte VL length must be rejected"
        );

        let mut slice = &[241u8, 0][..];
        assert!(
            deserialize_len(&mut slice).is_err(),
            "truncated three-byte VL length must be rejected"
        );
    }

    #[test]
    fn test_p0_5_fee_overflow_rejected() {
        let (_sk_from, pk_from, _from_account, to_account) = test_keys();

        let params = RippleTransactionParameters::new_xrp_payment(
            to_account,
            12,
            248,
            0,
            1_000_000,
            vec![],
            pk_from,
        );
        let mut bytes = RippleTransaction::new(&params).unwrap().to_bytes().unwrap();

        // Replace Fee = 12 drops (`68 400000000000000c`) with
        // Fee = 2^32 + 1 drops (`68 4000000100000001`).
        let original_fee = [0x68u8, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c];
        let high_fee = [0x68u8, 0x40, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01];

        let fee_pos = bytes
            .windows(original_fee.len())
            .position(|window| window == original_fee)
            .expect("Fee field not found in serialized transaction");
        bytes[fee_pos..fee_pos + high_fee.len()].copy_from_slice(&high_fee);

        let result = RippleTransaction::from_bytes(&bytes);
        assert!(
            result.is_err(),
            "Fee above u32::MAX must be rejected instead of truncated"
        );
    }

    #[test]
    fn test_p0_5_fee_u32_max_roundtrip() {
        let (_sk_from, pk_from, _from_account, to_account) = test_keys();

        let params = RippleTransactionParameters::new_xrp_payment(
            to_account,
            u32::MAX,
            248,
            0,
            1_000_000,
            vec![],
            pk_from,
        );
        let tx = RippleTransaction::new(&params).unwrap();
        let bytes = tx.to_bytes().unwrap();
        let decoded = RippleTransaction::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.params.fee, u32::MAX);
    }

    #[test]
    fn test_from_bytes_rejects_trailing_bytes() {
        let (_sk_from, pk_from, _from_account, to_account) = test_keys();

        let params = RippleTransactionParameters::new_xrp_payment(
            to_account,
            12,
            248,
            0,
            1_000_000,
            vec![],
            pk_from,
        );
        let mut bytes = RippleTransaction::new(&params).unwrap().to_bytes().unwrap();

        // Terminate the root object, then append an extra byte that must not be ignored.
        bytes.push(0xE1);
        bytes.push(0x00);

        let result = RippleTransaction::from_bytes(&bytes);
        assert!(
            result.is_err(),
            "trailing bytes after root object must be rejected"
        );
    }

    #[test]
    fn test_from_st_rejects_duplicate_top_level_field() {
        let (_sk_from, pk_from, _from_account, to_account) = test_keys();

        let params = RippleTransactionParameters::new_xrp_payment(
            to_account,
            12,
            248,
            0,
            1_000_000,
            vec![],
            pk_from,
        );
        let mut bytes = RippleTransaction::new(&params).unwrap().to_bytes().unwrap();

        // Append a duplicate Fee field (field id 0x68, value 12 drops).
        bytes.extend_from_slice(&[0x68, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c]);

        let result = RippleTransaction::from_bytes(&bytes);
        assert!(
            result.is_err(),
            "duplicate top-level transaction fields must be rejected"
        );
    }

    #[test]
    fn test_from_bytes_rejects_truncated_field() {
        let (_sk_from, pk_from, _from_account, to_account) = test_keys();

        let params = RippleTransactionParameters::new_xrp_payment(
            to_account,
            12,
            248,
            0,
            1_000_000,
            vec![],
            pk_from,
        );
        let mut bytes = RippleTransaction::new(&params).unwrap().to_bytes().unwrap();
        bytes.pop();

        let result = RippleTransaction::from_bytes(&bytes);
        assert!(
            result.is_err(),
            "truncated transaction fields must be rejected"
        );
    }
}
