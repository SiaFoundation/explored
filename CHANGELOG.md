## 0.4.8 (2026-12-16)

### Fixes

- Update core to v0.22.2 and coreutils to v0.25.7
- Update coreutils to v0.25.5

## 0.4.7 (2026-11-10)

### Features

#### Add CHF exchange rate

The `/exchange-rate/siacoin/chf` endpoint now returns the Siacoin price in Swiss francs. The rate is sourced from CoinGecko only, since Kraken does not list an SC/CHF pair.

## 0.4.6 (2026-10-30)

### Fixes

- Update coreutils to v0.25.3

## 0.4.5 (2026-10-23)

### Fixes

- Update core from v0.21.7 to v0.21.8 and coreutils from v0.25.0 to v0.25.1.

## 0.4.4 (2026-08-31)

### Fixes

- Update coreutils to v0.24.0

## 0.4.3 (2026-07-13)

### Fixes

- Update go.sia.tech/core to v0.21.6.
- Update go.sia.tech/coreutils to v0.23.5.

## 0.4.2 (2026-07-05)

### Features

- Add basic postgres

### Fixes

- Update coreutils to v0.23.2 and core to v0.21.4

#### Cap exponential scan backoff

Cap the exponential backoff for failed host scans at 3 days. Previously the backoff was unbounded, which meant a host with a high failure streak could overflow `time.Duration` and be permanently excluded from scanning.

## 0.2.0 (2026-05-15)

### Breaking Changes

- Add offset and limit to `ContractsKey` and `V2ContractsKey`

### Features

- Add ability to search unconfirmed transactions
- Support unconfirmed transactions lookup
- Update Go to 1.26.0.

### Fixes

- Cache host metrics
- Log warning when API response time exceeds 10 seconds
- Update core to v0.20.0.
- Update coreutils from v0.21.0 to v0.21.1
- Update coreutils to v0.21.3.

## 0.1.3 (2026-01-05)

### Features

- Add `[GET] /addresses/:address/checkpoint` to return the first chain index an address was seen on chain.
- Made syncer peer cap configurable

## 0.1.2 (2025-11-18)

### Fixes

- Update core to v0.18.1 and coreutils to v0.18.7

## 0.1.1 (2025-07-02)

### Fixes

- Added missing block foreign key indices.
- Increase max inflight RPCs to handle Mainnet traffic.
- Update core to v0.14.1 and coreutils to v0.16.4
