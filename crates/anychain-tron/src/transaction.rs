use crate::protocol::Tron::transaction::{Contract, Raw as TransactionRaw};
use crate::protocol::Tron::Transaction as TransactionProto;
use crate::trx;
use crate::{TronAddress, TronFormat, TronPublicKey};
use anychain_core::utilities::crypto;
use anychain_core::Transaction;
use anychain_core::TransactionError;
use anychain_core::TransactionId;
use protobuf::Message;
use std::fmt;
use std::str::FromStr;

/// Represents the parameters for a Tron transaction
#[derive(Debug, Clone, PartialEq)]
pub struct TronTransactionParameters {
    pub ref_block_hash: Vec<u8>,
    pub ref_block_bytes: Vec<u8>,
    pub fee_limit: i64,
    pub expiration: i64,
    pub timestamp: i64,
    pub memo: String,
    pub contract: Contract,
}

impl TronTransactionParameters {
    pub fn set_ref_block(&mut self, number: i64, hash: &str) {
        let hash = hex::decode(hash);
        assert!(
            hash.is_ok(),
            "invalid ref block hash: {}",
            hash.err().map(|e| e.to_string()).unwrap_or_default()
        );
        let hash = hash.unwrap();
        assert!(
            hash.len() >= 16,
            "invalid ref block hash length: expected at least 16 bytes, got {}",
            hash.len()
        );
        self.ref_block_bytes = vec![((number & 0xff00) >> 8) as u8, (number & 0xff) as u8];
        self.ref_block_hash = hash[8..16].to_vec();
    }

    pub fn set_contract(&mut self, mut ct: Contract) {
        if ct.Permission_id == 0 && self.contract.Permission_id != 0 {
            ct.Permission_id = self.contract.Permission_id;
        }
        self.contract = ct;
    }

    pub fn set_permission_id(&mut self, permission_id: i32) {
        self.contract.Permission_id = permission_id;
    }

    pub fn set_timestamp(&mut self, time: i64) {
        self.timestamp = time;
    }

    pub fn set_expiration(&mut self, time: i64) {
        self.expiration = time;
    }

    pub fn set_fee_limit(&mut self, fee: i64) {
        self.fee_limit = fee;
    }

    pub fn to_transaction_raw(&self) -> Result<TransactionRaw, TransactionError> {
        let mut raw = TransactionRaw::new();
        let mut timestamp = self.timestamp;
        // if timestamp equals 0, means the tx is new
        if self.timestamp == 0 {
            timestamp = trx::timestamp_millis();
        }
        raw.contract = vec![self.contract.clone()];
        if !self.memo.is_empty() {
            self.memo.as_bytes().clone_into(&mut raw.data)
        }

        if self.fee_limit != 0 {
            raw.fee_limit = self.fee_limit;
        }

        raw.timestamp = timestamp;
        raw.expiration = timestamp.checked_add(self.expiration).ok_or_else(|| {
            TransactionError::Message("tron transaction expiration overflow".to_string())
        })?;
        raw.ref_block_bytes.clone_from(&self.ref_block_bytes);
        raw.ref_block_hash.clone_from(&self.ref_block_hash);

        Ok(raw)
    }
}

impl Default for TronTransactionParameters {
    fn default() -> Self {
        Self {
            ref_block_hash: Default::default(),
            ref_block_bytes: Default::default(),
            fee_limit: 0,
            timestamp: 0,
            expiration: 1000 * 60 * 5_i64,
            memo: "".to_string(),
            contract: Default::default(),
        }
    }
}

/// Represents an Ethereum transaction signature
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TronTransactionSignature(Vec<u8>);

impl TronTransactionSignature {
    pub fn new(rs: &[u8], recid: u8) -> Self {
        let mut vec = rs.to_owned();
        vec.push(recid);
        TronTransactionSignature(vec)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.clone()
    }
}

/// Represents an Ethereum transaction id
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TronTransactionId {
    pub txid: Vec<u8>,
}

impl TransactionId for TronTransactionId {}

impl fmt::Display for TronTransactionId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", hex::encode(&self.txid))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TronTransaction {
    pub data: TronTransactionParameters,
    pub signature: Option<TronTransactionSignature>,
}

impl FromStr for TronTransaction {
    type Err = TransactionError;

    fn from_str(tx: &str) -> Result<Self, Self::Err> {
        Self::from_bytes(&hex::decode(tx)?)
    }
}

impl Transaction for TronTransaction {
    type Address = TronAddress;
    type Format = TronFormat;
    type PublicKey = TronPublicKey;
    type TransactionId = TronTransactionId;
    type TransactionParameters = TronTransactionParameters;

    fn new(params: &Self::TransactionParameters) -> Result<Self, TransactionError> {
        // Pin the timestamp once so that the txID computed for signing and the
        // bytes produced later by `sign`/`to_bytes` stay consistent.
        let mut data = params.clone();
        if data.timestamp == 0 {
            data.timestamp = trx::timestamp_millis();
        }
        Ok(Self {
            data,
            signature: None,
        })
    }

    fn sign(&mut self, signature: Vec<u8>, recid: u8) -> Result<Vec<u8>, TransactionError> {
        self.signature = Some(TronTransactionSignature::new(&signature, recid));
        self.to_bytes()
    }

    fn from_bytes(stream: &[u8]) -> Result<Self, TransactionError> {
        let illegal_stream =
            || TransactionError::Message("illegal tron transaction stream".to_string());

        let (raw, sig) = match TransactionProto::parse_from_bytes(stream) {
            Ok(tx) if !tx.signature.is_empty() => {
                let raw = tx.raw_data.into_option().ok_or_else(|| {
                    TransactionError::Message(
                        "illegal tron transaction: signed transaction has no raw_data".to_string(),
                    )
                })?;
                let sig = tx.signature.into_iter().next().ok_or_else(illegal_stream)?;
                match sig.len() == 65 {
                    true => (raw, Some(TronTransactionSignature(sig))),
                    false => (raw, None),
                }
            }
            Ok(tx) => {
                // An unsigned `Transaction` proto only has `raw_data`, which shares
                // the field-1 wire tag with `Transaction.raw.ref_block_bytes`. Use
                // the embedded raw when it looks like a real transaction, otherwise
                // fall back to parsing the stream directly as a `TransactionRaw`.
                let proto_raw = tx.raw_data.into_option();
                match proto_raw {
                    Some(raw) if raw.contract.len() == 1 => (raw, None),
                    proto_raw => match TransactionRaw::parse_from_bytes(stream) {
                        Ok(raw) => (raw, None),
                        Err(_) => match proto_raw {
                            Some(raw) => (raw, None),
                            None => return Err(illegal_stream()),
                        },
                    },
                }
            }
            Err(_) => match TransactionRaw::parse_from_bytes(stream) {
                Ok(raw) => (raw, None),
                Err(_) => return Err(illegal_stream()),
            },
        };

        if raw.contract.len() != 1 {
            return Err(TransactionError::Message(format!(
                "illegal tron transaction: expected exactly 1 contract, got {}",
                raw.contract.len()
            )));
        }
        if raw.expiration < raw.timestamp {
            return Err(TransactionError::Message(
                "illegal tron transaction: expiration precedes timestamp".to_string(),
            ));
        }
        let expiration = raw.expiration.checked_sub(raw.timestamp).ok_or_else(|| {
            TransactionError::Message(
                "illegal tron transaction: expiration - timestamp overflow".to_string(),
            )
        })?;

        let param = TronTransactionParameters {
            timestamp: raw.timestamp,
            expiration,
            ref_block_bytes: raw.ref_block_bytes.clone(),
            ref_block_hash: raw.ref_block_hash.clone(),
            memo: String::from_utf8(raw.data.clone())
                .map_err(|e| TransactionError::Crate("protobuf", e.to_string()))?,
            fee_limit: raw.fee_limit,
            contract: raw.contract.into_iter().next().ok_or_else(illegal_stream)?,
        };

        Ok(Self {
            data: param,
            signature: sig,
        })
    }

    fn to_bytes(&self) -> Result<Vec<u8>, TransactionError> {
        let raw = self.data.to_transaction_raw()?;
        match &self.signature {
            Some(sign) => {
                let mut signed_tx = TransactionProto::new();
                signed_tx.raw_data = ::protobuf::MessageField::some(raw);
                signed_tx.signature = vec![sign.to_bytes()];
                signed_tx
                    .write_to_bytes()
                    .map_err(|e| TransactionError::Crate("protobuf", e.to_string()))
            }
            None => raw
                .write_to_bytes()
                .map_err(|e| TransactionError::Crate("protobuf", e.to_string())),
        }
    }

    fn to_transaction_id(&self) -> Result<Self::TransactionId, TransactionError> {
        Ok(Self::TransactionId {
            txid: crypto::sha256(&self.to_bytes()?).to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn build_trx_transaction() -> TronTransaction {
        let addr_from = "TG7jQ7eGsns6nmQNfcKNgZKyKBFkx7CvXr";
        let addr_to = "TFk5LfscQv8hYM11mZYmi3ZcnRfFc4LLap";
        let amount = "10000000";
        let ct = trx::build_transfer_contract(addr_from, addr_to, amount).unwrap();
        let mut param = TronTransactionParameters::default();
        param.set_timestamp(trx::timestamp_millis());
        param.set_ref_block(
            26661399,
            "000000000196d21784deb05dee04c69ed112b8e078e74019f9a0b1df6adc414e",
        );
        param.set_contract(ct);

        TronTransaction::new(&param).unwrap()
    }

    #[test]
    pub fn test_txid() {
        let transaction = build_trx_transaction();
        dbg!("{}", transaction.to_transaction_id().unwrap());
        let raw = transaction.data.to_transaction_raw().unwrap();
        let raw_bytes = crypto::sha256(&raw.write_to_bytes().unwrap());
        dbg!("{}", hex::encode(raw_bytes));

        assert_eq!(transaction.to_transaction_id().unwrap().txid, raw_bytes);
    }

    #[test]
    fn test_build_tx2() {
        let from_addr = "TYn6xn1aY3hrsDfLzpyPQtDiKjHEU8Hsxm";
        let to_addr = "TG7jQ7eGsns6nmQNfcKNgZKyKBFkx7CvXr";
        let amount = "1000000"; // 以Sun为单位
        let block_height = 27007120;
        let block_hash = "00000000019c1890f87d110a81d815b9a38a3e62d44a00a7c8fd50a7b322a2df";

        let ct = trx::build_transfer_contract(from_addr, to_addr, amount).unwrap();
        let mut param = TronTransactionParameters::default();
        param.set_timestamp(trx::timestamp_millis());
        param.set_ref_block(block_height, block_hash);
        param.set_contract(ct);
        let transaction = TronTransaction::new(&param).unwrap();

        let bytes = transaction.to_bytes().unwrap();

        dbg!("{}", hex::encode(bytes));
        dbg!("{}", transaction.to_transaction_id().unwrap());
        dbg!("{:?}", transaction.data);
    }

    #[test]
    pub fn test_from_bytes() {
        let raw = "0a0218902208f87d110a81d815b9409994dbfaac305a67080112630a2d747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e5472616e73666572436f6e747261637412320a1541fa3146ab779ce02392d11209f524ee75d4088a45121541436d74fc1577266b7290b85801145d9c5287e19418c0843d70b9bfd7faac30900180ade204";
        let txid = "519f9d0bdc17d4a083b2676a4e9dce5679045107e7c9a9dad848891ee845235d";
        let transaction = TronTransaction::from_bytes(&hex::decode(raw).unwrap()).unwrap();
        let bytes = transaction.to_bytes().unwrap();
        //println!("{}",transaction.to_transaction_id().unwrap());
        //println!("{:?}",transaction.data);
        assert_eq!(raw, hex::encode(bytes));

        assert_eq!(txid, transaction.to_transaction_id().unwrap().to_string());
    }

    #[test]
    pub fn test_raw() {
        let raw = "0a025aa722088cb23bfcb18ea03c40facee394ad305a67080112630a2d747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e5472616e73666572436f6e747261637412320a1541fa3146ab779ce02392d11209f524ee75d4088a45121541436d74fc1577266b7290b85801145d9c5287e19418c0843d709afadf94ad30900180ade204";
        let transaction = TronTransaction::from_bytes(&hex::decode(raw).unwrap());
        assert!(transaction.is_ok());
        dbg!("{:?}", transaction.unwrap().data);
    }

    #[test]
    fn test_permission_id_round_trip() {
        let addr_from = "TYn6xn1aY3hrsDfLzpyPQtDiKjHEU8Hsxm";
        let addr_to = "TG7jQ7eGsns6nmQNfcKNgZKyKBFkx7CvXr";
        let block_height = 43785827;
        let block_hash = "00000000029c1e638dc7c7c2800e88bb20b8f57adfc4c9f417df8d86c2e8537b";

        let ct0 = trx::build_transfer_contract(addr_from, addr_to, "1000000").unwrap();
        let mut param0 = TronTransactionParameters::default();
        param0.set_timestamp(1719572137182);
        param0.set_ref_block(block_height, block_hash);
        param0.set_contract(ct0);
        let tx0 = TronTransaction::new(&param0).unwrap();

        // set_permission_id after set_contract
        let ct1 = trx::build_transfer_contract(addr_from, addr_to, "1000000").unwrap();
        let mut param1 = TronTransactionParameters::default();
        param1.set_timestamp(1719572137182);
        param1.set_ref_block(block_height, block_hash);
        param1.set_contract(ct1);
        param1.set_permission_id(3);
        let mut tx1 = TronTransaction::new(&param1).unwrap();

        assert_ne!(tx0.to_bytes().unwrap(), tx1.to_bytes().unwrap());
        assert_ne!(
            tx0.to_transaction_id().unwrap(),
            tx1.to_transaction_id().unwrap()
        );

        let raw_bytes = tx1.to_bytes().unwrap();
        let parsed_raw = TronTransaction::from_bytes(&raw_bytes).unwrap();
        assert_eq!(parsed_raw.data.contract.Permission_id, 3);

        let signed_bytes = tx1.sign(vec![1u8; 64], 1).unwrap();
        let parsed_signed = TronTransaction::from_bytes(&signed_bytes).unwrap();
        assert_eq!(parsed_signed.data.contract.Permission_id, 3);

        // set_permission_id before set_contract
        let ct2 = trx::build_transfer_contract(addr_from, addr_to, "1000000").unwrap();
        let mut param2 = TronTransactionParameters::default();
        param2.set_timestamp(1719572137182);
        param2.set_ref_block(block_height, block_hash);
        param2.set_permission_id(3);
        param2.set_contract(ct2);
        let tx2 = TronTransaction::new(&param2).unwrap();
        assert_eq!(tx2.to_bytes().unwrap(), raw_bytes);
    }

    #[test]
    fn test_set_ref_block_validation() {
        let mut param = TronTransactionParameters::default();
        param.set_ref_block(1, &"00".repeat(16));

        let hash = "000000000196d21784deb05dee04c69ed112b8e078e74019f9a0b1df6adc414e";
        param.set_ref_block(26661399, hash);
        assert_eq!(
            param.ref_block_hash,
            hex::decode(hash).unwrap()[8..16].to_vec()
        );
    }

    #[test]
    #[should_panic(expected = "invalid ref block hash")]
    fn test_set_ref_block_invalid_hex_panics() {
        TronTransactionParameters::default().set_ref_block(1, "zz");
    }

    #[test]
    #[should_panic(expected = "invalid ref block hash length")]
    fn test_set_ref_block_short_hash_panics() {
        TronTransactionParameters::default().set_ref_block(1, &"00".repeat(15));
    }

    #[test]
    fn poc_default_timestamp_deterministic_txid_and_bytes() {
        let ct = trx::build_transfer_contract(
            "TG7jQ7eGsns6nmQNfcKNgZKyKBFkx7CvXr",
            "TFk5LfscQv8hYM11mZYmi3ZcnRfFc4LLap",
            "10000000",
        )
        .unwrap();
        let mut param = TronTransactionParameters::default();
        param.set_contract(ct);

        let mut tx = TronTransaction::new(&param).unwrap();
        assert_ne!(tx.data.timestamp, 0);

        let raw1 = tx.data.to_transaction_raw().unwrap();
        let id1 = tx.to_transaction_id().unwrap();
        let bytes1 = tx.to_bytes().unwrap();

        let raw2 = tx.data.to_transaction_raw().unwrap();
        let id2 = tx.to_transaction_id().unwrap();
        let bytes2 = tx.to_bytes().unwrap();

        assert_eq!(raw1, raw2);
        assert_eq!(id1, id2);
        assert_eq!(bytes1, bytes2);
        assert_eq!(id1.txid, crypto::sha256(&raw1.write_to_bytes().unwrap()));

        let signed = tx.sign(vec![1u8; 64], 1).unwrap();
        let signed_proto = TransactionProto::parse_from_bytes(&signed).unwrap();
        let signed_raw = signed_proto.raw_data.into_option().unwrap();
        assert_eq!(
            signed_raw.write_to_bytes().unwrap(),
            raw1.write_to_bytes().unwrap()
        );
        assert_eq!(
            id1.txid,
            crypto::sha256(&signed_raw.write_to_bytes().unwrap())
        );

        let parsed = TronTransaction::from_bytes(&signed).unwrap();
        let parsed_raw = parsed.data.to_transaction_raw().unwrap();
        assert_eq!(parsed_raw.timestamp, raw1.timestamp);
        assert_eq!(parsed_raw.expiration, raw1.expiration);
    }

    #[test]
    fn test_to_transaction_raw_expiration_overflow() {
        let ct = trx::build_transfer_contract(
            "TG7jQ7eGsns6nmQNfcKNgZKyKBFkx7CvXr",
            "TFk5LfscQv8hYM11mZYmi3ZcnRfFc4LLap",
            "10000000",
        )
        .unwrap();
        let mut param = TronTransactionParameters::default();
        param.set_timestamp(i64::MAX);
        param.set_expiration(1);
        param.set_contract(ct);
        let tx = TronTransaction::new(&param).unwrap();
        assert!(tx.data.to_transaction_raw().is_err());
    }

    #[test]
    fn poc_from_bytes_unsigned_tx_proto() {
        let tx = build_trx_transaction();
        let raw = tx.data.to_transaction_raw().unwrap();
        let mut proto = TransactionProto::new();
        proto.raw_data = ::protobuf::MessageField::some(raw);
        let bytes = proto.write_to_bytes().unwrap();

        let parsed = TronTransaction::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.data, tx.data);
        assert!(parsed.signature.is_none());
    }

    #[test]
    fn poc_from_bytes_malformed_and_empty_return_err() {
        assert!(TronTransaction::from_bytes(&[]).is_err());

        let mut signed_without_raw = TransactionProto::new();
        signed_without_raw.signature = vec![vec![1u8; 65]];
        let bytes = signed_without_raw.write_to_bytes().unwrap();
        assert!(TronTransaction::from_bytes(&bytes).is_err());

        let contract = trx::build_transfer_contract(
            "TG7jQ7eGsns6nmQNfcKNgZKyKBFkx7CvXr",
            "TFk5LfscQv8hYM11mZYmi3ZcnRfFc4LLap",
            "10000000",
        )
        .unwrap();

        let mut raw = TransactionRaw::new();
        raw.timestamp = 1_000;
        raw.expiration = 2_000;
        let mut bytes = raw.write_to_bytes().unwrap();
        assert!(TronTransaction::from_bytes(&bytes).is_err());

        raw.contract = vec![contract.clone()];
        bytes = raw.write_to_bytes().unwrap();
        assert!(TronTransaction::from_bytes(&bytes).is_ok());

        raw.contract = vec![contract.clone(), contract.clone()];
        bytes = raw.write_to_bytes().unwrap();
        assert!(TronTransaction::from_bytes(&bytes).is_err());

        raw.contract = vec![contract.clone()];
        raw.expiration = 500;
        bytes = raw.write_to_bytes().unwrap();
        assert!(TronTransaction::from_bytes(&bytes).is_err());

        raw.timestamp = i64::MIN;
        raw.expiration = i64::MAX;
        bytes = raw.write_to_bytes().unwrap();
        assert!(TronTransaction::from_bytes(&bytes).is_err());
    }
}
