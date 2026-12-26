mod audit_idle;
mod auth;
#[cfg(target_os = "linux")]
mod identity_repair;
mod ignored;
mod pg;
mod pins;
mod scopes;
mod sites;

#[cfg(target_os = "linux")]
mod pilot_controls;
mod security_b02_e05;
#[cfg(target_os = "linux")]
mod security_b03_e01;
mod security_b05_e08;
mod security_b06_e07;
#[cfg(target_os = "linux")]
mod security_b09_e01;
mod security_b09_sql;
#[cfg(target_os = "linux")]
mod security_b10_e02;
#[cfg(target_os = "linux")]
mod security_b10_trust;
#[cfg(target_os = "linux")]
mod security_b12_e03;
mod security_b13_e12;
#[cfg(target_os = "linux")]
mod security_b13_retention;
#[cfg(target_os = "linux")]
mod security_b14_restore;
#[cfg(target_os = "linux")]
mod security_b17_e10;
mod security_b19_access;
#[cfg(target_os = "linux")]
mod security_b19_ceremony;
#[cfg(target_os = "linux")]
mod security_b20_collection;
#[cfg(target_os = "linux")]
mod security_b20_workspace;
#[cfg(target_os = "linux")]
mod security_b21_references;
#[cfg(target_os = "linux")]
mod security_b23_dispatch;
#[cfg(target_os = "linux")]
mod security_b26_conversion;
#[cfg(target_os = "linux")]
mod security_capacity;

async fn tls_client(config: tokio_postgres::Config, ca: &str) -> tokio_postgres::Client {
    let (config, tls) = rsim_inventory::verified_connection(config, Some(ca)).unwrap();
    let (client, connection) = config.connect(tls).await.unwrap();
    tokio::spawn(connection);
    client
}
