# Demo networks

- [Enterprise](enterprise/) has 40 devices in Frankfurt and Paris. [Test a WAN failure](../README.md#explore-the-demo-network) and inspect the [Frankfurt WAN router configuration](enterprise/cycle-1/fra-wan2/config.txt).
- [Global](global/README.md) has 43 devices across two data centres, a campus, regional offices and branches. [Trace a blocked database reply](global/README.md#flows) and compare the Amsterdam firewall configuration in [cycle 1](global/cycle-1/ams-fw1/config.txt#L137-L154) and [cycle 2](global/cycle-2/ams-fw1/config.txt#L137-L154).

## How rsim reads the files

Use a separate empty store for each network. From the repository root, pass `demos/enterprise` or `demos/global` as the folder in `rsim-collect --data "$data" seed --demo <folder>`.

The [collector](../crates/rsim-collect/src/demo.rs) reads the device list from `devices.txt`. Each device's `commands.txt` maps commands to reply files. For example, [ams-fw1](global/cycle-1/ams-fw1/commands.txt) returns `config.txt` for `show running-config`. The collector processes these replies offline and writes snapshots to the store.

Cycle 1 contains the full set of replies. Each later cycle supplies only the files that changed. In cycle 3, `ams-fw1` still uses the configuration from cycle 2.

The [generator](../crates/rsim-collect/examples/demo_enterprise.rs) produces both sets of files. Run it to regenerate the inputs or [create a larger global network](https://alectothefirst.github.io/RSIM/rsim/collection/#global-demo-size). Both fixed networks are ready to seed from this checkout.
