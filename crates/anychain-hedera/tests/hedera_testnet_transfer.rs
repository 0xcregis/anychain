use hiero_sdk::{AccountId, AccountInfoQuery, Client, Hbar, PrivateKey, TransferTransaction};
use std::collections::HashMap;
use std::str::FromStr;

const PRIVATE_HEX_ALICE: &str = "0e4fd0cf299f45f27e269e92736f9d70a67df8bec332d0f3841d2d3f46379e2f";

#[ignore = "requires Hedera Testnet access and a funded operator account"]
#[tokio::test]
async fn test_transfer_alice_to_bob() {
    // 1. Setup client with ECDSA operator (Alice's funded account 0.0.8007608) to pay for the initial account creation
    let mut custom_nodes = HashMap::new();
    custom_nodes.insert(
        "35.237.119.55:50211".to_string(),
        AccountId::from_str("0.0.4").unwrap(),
    );
    let client = Client::for_network(custom_nodes).unwrap();
    let id_alice = AccountId::from_str("0.0.8007608").unwrap();
    let sk_alice = PrivateKey::from_str_ecdsa(PRIVATE_HEX_ALICE).unwrap();
    client.set_operator(id_alice, sk_alice);
    client.set_default_max_transaction_fee(Hbar::from_tinybars(1_000_000)); // Limit default max fee to 0.01 HBAR!

    let id_bob = AccountId::from_str("0.0.9549757").unwrap();

    let create_response = TransferTransaction::new()
        .hbar_transfer(id_alice, Hbar::from_tinybars(-100_000_000)) // Fund Bob with 0.05 HBAR
        .hbar_transfer(id_bob, Hbar::from_tinybars(100_000_000))
        .max_transaction_fee(Hbar::from_tinybars(78_000_000)) // 0.78 HBAR maximum fee to exactly cover actual creation fees within Alice's 84M balance limit
        .execute(&client)
        .await
        .unwrap();

    let _create_receipt = create_response.get_receipt(&client).await.unwrap();
    let info = AccountInfoQuery::new()
        .account_id(id_bob)
        .execute(&client)
        .await
        .unwrap();
    let id_bob = info.account_id;
    assert_eq!(id_bob, AccountId::from_str("0.0.9549757").unwrap());
    println!(
        "Successfully transferred {} HBARs to account: {}",
        1, id_bob
    );
}
