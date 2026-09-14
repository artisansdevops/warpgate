mod auth;
mod chain;
pub mod config;
mod handler;

use russh::ChannelStream;
use russh::client::Msg;
use warpgate_common::SshTunnelOptions;
use warpgate_core::Services;

/// Opens a `direct-tcpip` tunnel to `tunnel.host:tunnel.port` through the SSH
/// target it references, for a `connect_via` dial. See [`chain::dial`].
///
/// Host key checking, client keys and algorithm selection come from
/// `warpgate-protocol-ssh`, so a tunnel trusts and authenticates to an SSH
/// target exactly like an interactive session does.
pub async fn dial_tunnel(
    services: &Services,
    tunnel: &SshTunnelOptions,
) -> anyhow::Result<ChannelStream<Msg>> {
    chain::dial(services, tunnel).await
}
