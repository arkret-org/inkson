//! Local isolated Windows fixture. Seed only the returning Device and one
//! retained segment. All grants, history, ciphertext and revocation come from
//! the normal application transports.
use std::io::{Read, Write};
use std::sync::OnceLock;

use anyhow::{Result, ensure};
use arkret_sdk::{AccountId, ActorId, DeviceId, Did, EndpointId, RealmId};

pub(crate) struct Device {
    pub principal: Did,
    pub device: DeviceId,
    pub realm: RealmId,
    pub account: AccountId,
}

pub(crate) static DEVICE: OnceLock<Device> = OnceLock::new();

pub(crate) fn enabled() -> bool {
    std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--cotest-workspace")
}

fn frame<T: serde::de::DeserializeOwned>() -> Result<T> {
    let mut input = std::io::stdin().lock();
    let mut size = [0; 4];
    input.read_exact(&mut size)?;
    let len = u32::from_le_bytes(size) as usize;
    ensure!((1..=262144).contains(&len));
    let mut bytes = zeroize::Zeroizing::new(vec![0; len]);
    input.read_exact(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}

pub(crate) fn prepare() -> Result<()> {
    if !enabled() {
        return Ok(());
    }
    let (station, principal, device, account, segment): (
        String,
        Did,
        DeviceId,
        AccountId,
        arkret_models_crypto::CallCaptureSegmentKey,
    ) = frame()?;
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    std::io::stdin().read_exact(&mut seed[..])?;
    let url = url::Url::parse(&station)?;
    ensure!(url.scheme() == "https" && url.host_str() == Some("127.0.0.1") && url.path() == "/");
    ensure!(arkret_sdk::project_did_to_core_id(&principal)? == account.principal_id);
    let profile = std::path::PathBuf::from(
        std::env::var_os("INKSON_CONFIG_PATH").ok_or_else(|| anyhow::anyhow!("profile"))?,
    );
    ensure!(
        profile.is_absolute()
            && !profile.exists()
            && profile.parent()
                == std::env::var_os("APPDATA")
                    .map(std::path::PathBuf::from)
                    .as_deref()
    );
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let user = crate::secure_key_store::UserLocalStore::new(account.clone(), device.clone())?;
    user.save_device_id(secure.as_ref(), &device)?;
    let actor = ActorId::account(account.clone());
    let endpoint = EndpointId::Device {
        device_id: device.clone(),
    };
    let vault =
        garth::mls::content_roots::ContentRootVault::new(secure.as_ref(), &actor, &endpoint);
    std::thread::scope(|scope| {
        scope
            .spawn(|| -> Result<()> {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(async {
                        user.save_signing_seed_durable(secure.as_ref(), &seed)
                            .await?;
                        vault.retain_capture_segment(&segment).await?;
                        Ok(())
                    })
            })
            .join()
            .map_err(|_| anyhow::anyhow!("fixture thread"))?
    })?;
    crate::config::LocalConfigStore::default().save_neutral_station_choice(&station)?;
    ensure!(
        DEVICE
            .set(Device {
                principal,
                device,
                account,
                realm: segment.realm_id
            })
            .is_ok()
    );
    Ok(())
}

pub(crate) fn authorize(url: &str, state: &str) -> Result<String> {
    // Send only the standard authorization URL, never the PKCE verifier.
    println!("INKSON_AUTHORIZE={url}");
    std::io::stdout().flush()?;
    let redirect: String = frame()?;
    crate::identity::account_auth::loopback::test_redirect(&redirect, state)?;
    Ok(redirect)
}
