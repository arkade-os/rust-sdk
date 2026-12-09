# ark-executor

Client for an [Arkade Executor](https://github.com/arkade-os/executor), a service that renews a wallet's coins while the wallet is offline, and the `DelegatedVtxo` contract it renews.

Coins sent to a `DelegatedVtxo` address are renewed by the executor without the owner's key: arkd runs the contract's covenant and signs the renewal. The wallet registers the contract with the executor once and pre-signs nothing.

## Install

```toml
[dependencies]
ark-executor = "0.13.0"
```

## Documentation

API documentation is available on [docs.rs/ark-executor](https://docs.rs/ark-executor).
