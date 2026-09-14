use std::sync::Arc;
use std::time::Duration;

use warpgate_common::{SshCryptoLevel, TargetSSHOptions};
use warpgate_db_entities::Parameters;
use warpgate_protocol_ssh::preferred_algos;

/// Builds the `russh` client config for connecting to `ssh_options`, the same
/// way interactive SSH sessions do: the target's crypto level picks the
/// algorithms, and the global parameters set keepalive and inactivity timeout.
pub fn build_ssh_config(
    ssh_options: &TargetSSHOptions,
    parameters: &Parameters::Model,
) -> Arc<russh::client::Config> {
    let mut config = russh::client::Config::default();
    config.preferred = preferred_algos(ssh_options.crypto_level);
    config.nodelay = true;
    // Extra time for the "closing due to inactivity" message to be sent
    config.inactivity_timeout = Some(parameters.ssh_inactivity_timeout() + Duration::from_secs(10));
    config.keepalive_interval = parameters.ssh_keepalive_interval();
    if ssh_options.crypto_level == SshCryptoLevel::AllowLegacy
        && let Ok(gex) = russh::client::GexParams::new(2048, 2048, 8192)
    {
        config.gex = gex;
    }
    Arc::new(config)
}
