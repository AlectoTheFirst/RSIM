mod auth;
mod ignored;
mod pg;
mod pins;
mod scopes;
mod sites;

mod security_b02_e05;
#[cfg(target_os = "linux")]
mod security_b03_e01;
mod security_b05_e08;
mod security_b06_e07;

async fn tls_client(config: tokio_postgres::Config, ca: &str) -> tokio_postgres::Client {
    let (config, tls) = rsim_inventory::verified_connection(config, Some(ca)).unwrap();
    let (client, connection) = config.connect(tls).await.unwrap();
    tokio::spawn(connection);
    client
}
