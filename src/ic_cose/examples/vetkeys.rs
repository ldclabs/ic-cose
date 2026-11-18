use candid::Principal;
use ic_agent::{identity::BasicIdentity, Identity};
use ic_cose::agent::{build_agent, build_local_agent};
use ic_cose::client::{Client, CoseSDK};
use ic_cose::rand_bytes;
use ic_cose::vetkeys::{IbeCiphertext, IbeIdentity, IbeSeed};
use ic_cose_types::types::SettingPath;
use std::{process::Command, sync::Arc};

const LOCAL_TEST_SEED: &str = "5b3770cbfd16d3ac610cc3cda0bc292a448f2c78d6634de6ee280df0a65e4c04";

// cargo run --example vetkeys
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let is_local = std::env::var("DFX_NETWORK").as_deref() != Ok("ic");
    let canister = match std::env::var("CANISTER_ID_IC_COSE_CANISTER") {
        Ok(canister) => canister,
        Err(std::env::VarError::NotPresent) if is_local => {
            let output = Command::new("dfx")
                .args(["canister", "id", "ic_cose_canister", "--network", "local"])
                .output()?;
            if !output.status.success() {
                return Err(String::from_utf8_lossy(&output.stderr).into_owned().into());
            }
            String::from_utf8(output.stdout)?.trim().to_owned()
        }
        Err(std::env::VarError::NotPresent) => "53cyg-yyaaa-aaaap-ahpua-cai".into(),
        Err(err) => return Err(err.into()),
    };
    let canister = Principal::from_text(canister)?;
    let seed = match std::env::var("VETKEYS_SEED_HEX") {
        Ok(seed) => seed,
        Err(std::env::VarError::NotPresent) if is_local => LOCAL_TEST_SEED.into(),
        Err(_) => {
            return Err("Set VETKEYS_SEED_HEX to a 32-byte Ed25519 seed encoded as hex".into())
        }
    };
    let mut sk = [0; 32];
    hex::decode_to_slice(seed, &mut sk)?;
    let id = BasicIdentity::from_raw_key(&sk);
    println!("Principal: {}", id.sender()?);

    let host = if is_local {
        "http://127.0.0.1:4943"
    } else {
        "https://icp-api.io"
    };
    let agent = if is_local {
        build_local_agent(host, Arc::new(id)).await
    } else {
        build_agent(host, Arc::new(id)).await
    }?;
    let cli = Client::new(Arc::new(agent), canister);

    let key = vec![0u8, 1, 2, 3].into();
    let path = SettingPath {
        ns: std::env::var("VETKEYS_NAMESPACE").unwrap_or_else(|_| "_".into()),
        user_owned: true,
        subject: None,
        key,
        version: 1,
    };

    let (vk, dpk) = cli.vetkey(&path).await?;
    println!("Derived Public Key: {:?}", hex::encode(dpk.serialize()));

    let ibe_seed: [u8; 32] = rand_bytes();
    let ibe_seed = IbeSeed::from_bytes(&ibe_seed)?;
    let ibe_id = IbeIdentity::from_bytes(&path.key);
    let msg = b"Hello, LDC Labs!";
    let ciphertext = IbeCiphertext::encrypt(&dpk, &ibe_id, msg, &ibe_seed);
    let data = ciphertext.serialize();
    println!("Ciphertext: {:?}", hex::encode(&data));

    let ciphertext = IbeCiphertext::deserialize(&data)?;
    let decrypted = ciphertext.decrypt(&vk)?;
    assert_eq!(&decrypted, msg);
    Ok(())
}
