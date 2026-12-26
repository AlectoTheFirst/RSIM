// Device projection and vendor drivers shared by the conversion fixtures
// and the installed collector. Each supplies its own credential resolver
// and transport policy. No runtime fallback selects a different resolver.
struct Setup {
    devices: Vec<Device>,
    credentials: MemoryCredentials,
    profiles: Vec<(String, SshProfile)>,
    /// The profile of the consoles with no profile of their own.
    https: HttpsProfile,
    /// The profile of each console with its own profile.
    https_profiles: Vec<(String, HttpsProfile)>,
    /// The NX-OS switches that get `| json native`.
    native_json: Vec<String>,
    /// The devices with a time key, with their time limits.
    times: Vec<(String, TimeLimits)>,
    /// The retries after a 429 of each HTTPS device.
    https_retries: Vec<(String, u32)>,
    /// The request time of each HTTPS device with its own.
    request_timeouts: Vec<(String, Duration)>,
    /// The address of each VeloCloud orchestrator with its settings.
    api_servers: Vec<(String, ApiServer)>,
    /// The orchestrator settings of each VeloCloud device.
    orchestrators: Vec<(String, Orchestrator)>,
    /// The settings of each Equinix account.
    accounts: Vec<(String, Account)>,
    /// The settings of each Infrahub branch.
    instances: Vec<(String, Instance)>,
}

impl Setup {
    fn new() -> Setup {
        Setup {
            devices: Vec::new(),
            credentials: MemoryCredentials::new(),
            profiles: Vec::new(),
            https: HttpsProfile::default(),
            https_profiles: Vec::new(),
            native_json: Vec::new(),
            times: Vec::new(),
            https_retries: Vec::new(),
            request_timeouts: Vec::new(),
            api_servers: Vec::new(),
            orchestrators: Vec::new(),
            accounts: Vec::new(),
            instances: Vec::new(),
        }
    }
}

/// The use of a credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Use {
    /// SSH: a password, a private key or an agent.
    Ssh,
    /// HTTPS with an API key or a login.
    Https,
    /// HTTPS with a token: a VeloCloud orchestrator.
    Token,
    /// HTTPS with an OAuth2 client: an Equinix account.
    OAuth,
    /// HTTPS with a Proxmox VE API token.
    PveToken,
    /// HTTPS with an Infrahub API token.
    InfrahubKey,
}

impl Use {
    /// The use of a vendor.
    fn of(vendor: Vendor) -> Use {
        match vendor {
            Vendor::Unifi => Use::Https,
            Vendor::Velocloud => Use::Token,
            Vendor::Equinix => Use::OAuth,
            Vendor::Pve => Use::PveToken,
            Vendor::Infrahub => Use::InfrahubKey,
            Vendor::Vyos | Vendor::Nxos | Vendor::Iosxr | Vendor::Iosxe => Use::Ssh,
        }
    }
}

fn managed_input(
    c: &rsim_inventory::Credential,
    kind: CredentialKind,
    used: Use,
    mut secret: rsim_inventory::SecretInput,
) -> Result<Credential, String> {
    let user = c.user.clone().unwrap_or_default();
    match (kind, used) {
        (CredentialKind::Password, Use::Ssh | Use::Https) => Ok(Credential {
            user,
            secret: Secret::Password(std::mem::take(&mut secret.value)),
        }),
        (CredentialKind::Password, Use::Token) => {
            Err("a password credential is not a token of a VeloCloud orchestrator".into())
        }
        (CredentialKind::Password, Use::PveToken) => {
            Err("a password credential is not a token of a Proxmox VE device".into())
        }
        (CredentialKind::Password, Use::InfrahubKey) => {
            Err("a password credential is not a token of an Infrahub instance".into())
        }
        (CredentialKind::Password, Use::OAuth) if user.is_empty() => {
            Err("the OAuth2 client of an Equinix account needs its client id as the user".into())
        }
        (CredentialKind::Password, Use::OAuth) => Ok(Credential {
            user,
            secret: Secret::OAuthClient(std::mem::take(&mut secret.value)),
        }),
        (CredentialKind::ApiKey, Use::OAuth) => {
            Err("an api-key credential is not an OAuth2 client of an Equinix account".into())
        }
        (CredentialKind::SshKey, Use::Ssh) => Ok(Credential {
            user,
            secret: Secret::Key {
                pem: std::mem::take(&mut secret.value),
                passphrase: secret.passphrase.take(),
            },
        }),
        (CredentialKind::ApiKey, Use::Https) => Ok(Credential {
            user: String::new(),
            secret: Secret::ApiKey(std::mem::take(&mut secret.value)),
        }),
        (CredentialKind::ApiKey, Use::Token) => Ok(Credential {
            user: String::new(),
            secret: Secret::Token(std::mem::take(&mut secret.value)),
        }),
        (CredentialKind::ApiKey, Use::PveToken) => Ok(Credential {
            user: String::new(),
            secret: Secret::PveToken(std::mem::take(&mut secret.value)),
        }),
        (CredentialKind::ApiKey, Use::InfrahubKey) => Ok(Credential {
            user: String::new(),
            secret: Secret::InfrahubKey(std::mem::take(&mut secret.value)),
        }),
        (
            CredentialKind::SshKey,
            Use::Https | Use::Token | Use::OAuth | Use::PveToken | Use::InfrahubKey,
        ) => Err("an ssh-key credential is not a credential of HTTPS".into()),
        (CredentialKind::ApiKey, Use::Ssh) => {
            Err("an api-key credential is not a credential of SSH".into())
        }
    }
}

/// The credential of a name, from the inventory and its secrets.
fn reference(
    inv: &Inventory,
    secrets: &Secrets,
    name: &str,
    used: Use,
) -> Result<Credential, String> {
    let c = inv
        .credential(name)
        .ok_or_else(|| format!("no credential is named {name}"))?;
    credential_secret(secrets, c, used).map_err(|e| format!("the credential {name}: {e}"))
}

/// The secrets of the credential references of an inventory, with the
/// first user of each reference. A reference gives the secret of its use:
/// an API key or a password for HTTPS, a key, an agent or a password for
/// SSH.
#[derive(Default)]
struct References(BTreeMap<String, (Credential, String)>);

impl References {
    /// Adds the secret of a reference for a user. A reference whose
    /// secret for this user differs from its secret for an earlier user is
    /// an error, because the collector keeps one secret for each name.
    fn add(&mut self, name: &str, credential: Credential, user: String) -> Result<(), String> {
        match self.0.get(name) {
            Some((c, first)) if *c != credential => Err(format!(
                "the credential {name} gives {first} and {user} different secrets; \
                 give each use its own credential reference"
            )),
            Some(_) => Ok(()),
            None => {
                self.0.insert(name.to_string(), (credential, user));
                Ok(())
            }
        }
    }

    fn into_credentials(self) -> MemoryCredentials {
        let mut m = MemoryCredentials::new();
        for (name, (c, _)) in self.0 {
            m.insert(&name, c);
        }
        m
    }
}

/// The route of a name of the inventory. Each jump host gets its
/// credential. No name is a direct connection.
fn inventory_route(
    inv: &Inventory,
    secrets: &Secrets,
    name: Option<&str>,
    credentials: &mut References,
) -> Result<Route, String> {
    let Some(name) = name else {
        return Ok(Route::default());
    };
    let r = inv
        .route(name)
        .ok_or_else(|| format!("no route is named {name}"))?;
    let mut proxy = r
        .proxy
        .as_deref()
        .map(Proxy::parse)
        .transpose()
        .map_err(|e| format!("the route {name}: {e}"))?;
    if let (Some(p), Some(c)) = (&mut proxy, &r.proxy_credential) {
        let cred = reference(inv, secrets, c, Use::Ssh)?;
        let Secret::Password(password) = cred.secret else {
            return Err(format!(
                "the proxy credential {c} of {name} has no password"
            ));
        };
        let login = Some(ProxyLogin {
            user: cred.user,
            password,
        });
        match p {
            Proxy::Http { login: l, .. } | Proxy::Socks5 { login: l, .. } => *l = login,
        }
    }
    let mut jumps = Vec::new();
    for j in &r.jumps {
        let host = inv
            .jump_host(j)
            .ok_or_else(|| format!("no jump host is named {j}"))?;
        credentials.add(
            &host.credential,
            reference(inv, secrets, &host.credential, Use::Ssh)?,
            format!("the jump host {j} (SSH)"),
        )?;
        jumps.push(Jump {
            address: host.address.clone(),
            credential: host.credential.clone(),
            algorithms: match host.ssh_algorithms {
                rsim_inventory::SshAlgorithms::Modern => Algorithms::Modern,
                rsim_inventory::SshAlgorithms::Legacy => Algorithms::Legacy,
            },
        });
    }
    Ok(Route { proxy, jumps })
}

fn setup_from_resolved(
    inv: &Inventory,
    resolved: &[rsim_inventory::ResolvedDevice],
    secrets: &Secrets,
) -> Result<(Setup, Vec<String>), String> {
    let mut s = Setup::new();
    let client = client_config(secrets)?;
    let mut notes = Vec::new();
    let mut references = References::default();
    for d in resolved {
        let Some(vendor) = Vendor::ALL.into_iter().find(|v| v.name() == d.vendor) else {
            notes.push(format!(
                "{} is not collected: the vendor {} has no collector",
                d.name, d.vendor
            ));
            continue;
        };
        let st = &d.settings;
        let used = Use::of(vendor);
        let https = used != Use::Ssh;
        let credential = st
            .credential
            .value
            .clone()
            .ok_or_else(|| format!("the device {} has no credential", d.name))?;
        let secret = reference(inv, secrets, &credential, used)
            .map_err(|e| format!("the device {}: {e}", d.name))?;
        let token_id = match &secret.secret {
            Secret::Token(t) => velocloud::token_id(t),
            _ => String::new(),
        };
        let user = format!(
            "the device {} ({})",
            d.name,
            if https { "HTTPS" } else { "SSH" }
        );
        references.add(&credential, secret, user)?;
        let route = inventory_route(inv, secrets, st.route.value.as_deref(), &mut references)
            .map_err(|e| format!("the device {}: {e}", d.name))?;
        if vendor == Vendor::Equinix {
            s.accounts.push((
                d.name.clone(),
                Account {
                    network_edge: st.network_edge.value == rsim_inventory::NetworkEdge::On,
                    page_size: st.page_size.value,
                    bindings: inv
                        .bindings
                        .fabric_ports
                        .iter()
                        .filter(|b| b.account == d.name)
                        .map(|b| PortBinding {
                            fabric_port: b.fabric_port.clone(),
                            device: b.device.clone(),
                            port: b.port.clone(),
                        })
                        .collect(),
                    edge_bindings: inv
                        .bindings
                        .edge_devices
                        .iter()
                        .filter(|b| b.account == d.name)
                        .map(|b| EdgeBinding {
                            edge_device: b.edge_device.clone(),
                            device: b.device.clone(),
                        })
                        .collect(),
                },
            ));
            s.times.push((
                d.name.clone(),
                TimeLimits {
                    section: Duration::from_secs(st.paged_section_timeout_seconds.value.into()),
                    device: Duration::from_secs(st.timeout_seconds.value.into()),
                },
            ));
        } else if vendor == Vendor::Infrahub {
            s.instances.push((
                d.name.clone(),
                Instance {
                    branch: st.branch.value.clone(),
                    schema_profile: st.schema_profile.value.clone(),
                    page_size: st.page_size.value,
                    facility_filter: st.facility_filter.value.clone(),
                },
            ));
            s.times.push((
                d.name.clone(),
                TimeLimits {
                    section: Duration::from_secs(st.paged_section_timeout_seconds.value.into()),
                    device: Duration::from_secs(st.timeout_seconds.value.into()),
                },
            ));
        } else if st.timeout_seconds.is_set() || st.section_timeout_seconds.is_set() {
            s.times.push((
                d.name.clone(),
                TimeLimits {
                    section: Duration::from_secs(st.section_timeout_seconds.value.into()),
                    device: Duration::from_secs(st.timeout_seconds.value.into()),
                },
            ));
        }
        if https {
            let trust = transport_trust(d)?;
            s.https_profiles.push((
                d.name.clone(),
                HttpsProfile {
                    trust,
                    client: if vendor == Vendor::Unifi {
                        client.clone()
                    } else {
                        None
                    },
                },
            ));
            s.https_retries.push((d.name.clone(), st.retries.value));
            s.request_timeouts.push((
                d.name.clone(),
                Duration::from_secs(st.request_timeout_seconds.value.into()),
            ));
            if vendor == Vendor::Velocloud {
                let o = Orchestrator {
                    base: st
                        .api_base
                        .value
                        .as_deref()
                        .map_or(velocloud::DEFAULT_BASE.to_string(), |b| {
                            b.trim_end_matches('/').to_string()
                        }),
                    release: st.orchestrator_release.value.clone(),
                    concurrency: (st.concurrency.value as usize)
                        .clamp(1, velocloud::MAX_CONCURRENCY),
                    refresh: Duration::from_secs(st.refresh_seconds.value.into()),
                    token_id,
                };
                let api = ApiServer {
                    concurrency: o.concurrency,
                };
                match s.api_servers.iter().find(|(a, _)| *a == d.address) {
                    Some((_, first)) if *first != api => {
                        return Err(format!(
                            "the devices of the orchestrator {} have the concurrency {} and {}",
                            d.address, first.concurrency, api.concurrency
                        ));
                    }
                    Some(_) => {}
                    None => s.api_servers.push((d.address.clone(), api)),
                }
                s.orchestrators.push((d.name.clone(), o));
            }
        } else {
            let mut profile = SshProfile {
                algorithms: match st.ssh_algorithms.value {
                    rsim_inventory::SshAlgorithms::Modern => Algorithms::Modern,
                    rsim_inventory::SshAlgorithms::Legacy => Algorithms::Legacy,
                },
                mode: match st.ssh_mode.value {
                    rsim_inventory::SshMode::Exec => CommandMode::Exec,
                    rsim_inventory::SshMode::Shell => CommandMode::Shell,
                    rsim_inventory::SshMode::Connection => CommandMode::Connection,
                },
                ..SshProfile::default()
            };
            if matches!(vendor, Vendor::Nxos | Vendor::Iosxr | Vendor::Iosxe) {
                profile.max_channels = st.ssh_channels.value as usize;
            }
            let setup: &[&str] = match vendor {
                Vendor::Nxos => &SHELL_SETUP,
                Vendor::Iosxr => &IOSXR_SHELL_SETUP,
                Vendor::Iosxe => &IOSXE_SHELL_SETUP,
                _ => &[],
            };
            profile.shell_setup = setup.iter().map(|c| (*c).to_string()).collect();
            if vendor == Vendor::Nxos && st.nxos_json.value == rsim_inventory::NxosJson::Native {
                s.native_json.push(d.name.clone());
            }
            if profile != SshProfile::default() {
                s.profiles.push((d.name.clone(), profile));
            }
        }
        s.devices.push(Device {
            id: d.name.clone(),
            vendor,
            address: d.address.clone(),
            credential,
            site: d.console_site.clone(),
            capture_bgp: match st.capture_bgp.value {
                rsim_inventory::CaptureBgp::Off => CaptureBgp::Off,
                rsim_inventory::CaptureBgp::Sessions => CaptureBgp::Sessions,
                rsim_inventory::CaptureBgp::All => CaptureBgp::All,
            },
            route,
            interval: Duration::from_secs(st.interval_seconds.value.into()),
        });
    }
    if s.devices.is_empty() {
        return Err(format!(
            "the inventory at version {} has no device with a collector",
            inv.version
        ));
    }
    s.credentials = references.into_credentials();
    Ok((s, notes))
}

/// The devices of a setup, its sources and the time limits of its devices.
struct Collection {
    devices: Vec<Device>,
    sources: Vec<Arc<dyn Source>>,
    times: BTreeMap<String, TimeLimits>,
}

/// The sources of a setup, with its transports, and the time limits of its
/// devices. The VeloCloud source keeps its modules in `memory`.
fn sources(setup: Setup, trust: &Arc<TrustStore>, memory: &Arc<VelocloudMemory>) -> Collection {
    let credentials = Arc::new(setup.credentials);
    let mut ssh = SshTransport::new(credentials.clone(), trust.clone(), SshLimits::default());
    for (id, p) in setup.profiles {
        ssh = ssh.with_profile(&id, p);
    }
    let ssh = Arc::new(ssh);
    let mut nxos = NxosSource::new(ssh.clone());
    for id in &setup.native_json {
        nxos = nxos.with_native_json(id);
    }
    let vyos = VyosSource::new(ssh.clone());
    let iosxr = IosxrSource::new(ssh.clone());
    let iosxe = IosxeSource::new(ssh);
    let clock: Arc<dyn Clock> = Arc::new(TokioClock::system());
    let mut https = HttpsTransport::new(credentials, trust.clone(), HttpsLimits::default())
        .with_default_profile(setup.https)
        .with_clock(clock.clone());
    for (id, p) in setup.https_profiles {
        https = https.with_profile(&id, p);
    }
    for (id, n) in setup.https_retries {
        https = https.with_retries(&id, n);
    }
    for (id, t) in setup.request_timeouts {
        https = https.with_request_timeout(&id, t);
    }
    for (address, a) in setup.api_servers {
        https = https.with_api_server(&address, a);
    }
    let https: Arc<dyn Https> = Arc::new(https);
    let mut equinix = EquinixSource::new(https.clone());
    for (id, a) in setup.accounts {
        equinix = equinix.with_account(&id, a);
    }
    let pve = PveSource::new(https.clone());
    let mut infrahub = InfrahubSource::new(https.clone());
    for (id, i) in setup.instances {
        infrahub = infrahub.with_instance(&id, i);
    }
    let mut vco = VelocloudSource::new(https.clone(), memory.clone(), clock);
    for (id, o) in setup.orchestrators {
        vco = vco.with_orchestrator(&id, o);
    }
    let sources: Vec<Arc<dyn Source>> = vec![
        Arc::new(vyos),
        Arc::new(nxos),
        Arc::new(iosxr),
        Arc::new(iosxe),
        Arc::new(UnifiSource::new(https)),
        Arc::new(vco),
        Arc::new(equinix),
        Arc::new(pve),
        Arc::new(infrahub),
    ];
    Collection {
        devices: setup.devices,
        sources,
        times: setup.times.into_iter().collect(),
    }
}
