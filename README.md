# Zyri

Declarative Linux network management. One daemon, `zyrid`; one client,
`zyri`.

Zyri applies configuration from the version 1 YAML schema shared by nipart
and nmstate. Interfaces, addresses, routes, route rules, DNS, radio, and
Wi-Fi profiles live in a single document.

Each apply merges into the committed configuration, is applied
transactionally, and rolls back on failure. Committed state is persisted and
restored after a daemon restart. All capabilities are built into the daemon;
there is no plugin loading or daemonless mode.

## Quick start

Install and start the service, then apply a document:

```bash
sudo install -m 0644 package/zyri.service package/zyri-wait-online.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now zyri.service
sudo zyri apply host.yml
```

Inspect the result:

```bash
zyri
zyri show
zyri show --all
zyri show -s
zyri ping
```

The default control socket is `/run/zyri/zyri.sock`. Use `--socket PATH`
for a daemon started elsewhere.

## Wait online

`zyri-wait-online.service` is an optional oneshot unit that runs
`zyri wait-online` before `network-online.target`. It waits until the saved
`wait-online` conditions are met, such as a default gateway on an
interface with a usable link. Services ordered after
`network-online.target` use it to avoid starting before the network is
configured.

```bash
sudo systemctl enable zyri-wait-online.service
```

## Build

Requires Rust 1.96 or later.

```bash
cargo build --workspace
cargo test --workspace
make check
make docs
```

The integration tests require root privileges:

```bash
make integ-test
```

## Documentation

- [Zyri documentation](https://nispor.github.io/zyri/) ([source](docs/index.md))
- [Architecture](https://nispor.github.io/zyri/architecture.html)
- [Quick user guide](https://nispor.github.io/zyri/quick-guide.html)
- [Feature reference](https://nispor.github.io/zyri/features/index.html)
- [Operations](https://nispor.github.io/zyri/operations.html)

Build the HTML book with `make docs`, or preview it with `make doc-serv`.

## License

Apache-2.0. See [LICENSE](LICENSE).
