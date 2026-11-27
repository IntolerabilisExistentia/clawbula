# clawbula-cert

CLI tool for creating, signing, inspecting, and verifying clawbula certificates (ASN.1 DER, Ed25519 CA signatures, X25519 host keys) and network pre-shared keys. Run `clawbula-cert <command> --help` for all flags.

## Common commands

```sh
# Create a CA (valid 1 year) and a network key (net.psk, kept if already present)
clawbula-cert ca --name "Example CA" --networks 10.1.0.0/16

# Create a CA with explicit unsafe-network and group constraints
clawbula-cert ca --name "Example CA" --duration 5y \
    --networks 10.1.0.0/16,fd00:1::/48 \
    --unsafe-networks 0.0.0.0/0,::/0 --groups servers,laptops

# Encrypt the CA private key with a passphrase (prompted on the terminal)
clawbula-cert ca --name "Example CA" --networks 10.1.0.0/16 --encrypt

# Sign a host certificate (writes host1.crt and host1.key)
clawbula-cert sign --name host1 --networks 10.1.0.5/16 --groups laptops

# Sign an exit node certificate (each family needs an overlay address in --networks)
clawbula-cert sign --name exit1 --networks 10.1.0.1/16,fd00:1::1/64 \
    --unsafe-networks 0.0.0.0/0,::/0

# Keep the private key on the target host and sign only the public key
clawbula-cert keygen --out-key host2.key --out-pub host2.pub
clawbula-cert sign --name host2 --networks 10.1.0.6/16 --in-pub host2.pub

clawbula-cert print host1.crt            # pass --json for JSON output
clawbula-cert verify --ca ca.crt --crt host1.crt
clawbula-cert psk --out net.psk          # generate a standalone network key
```

## Notes

- `--networks` on a CA defines the overlay IP range and is required. `--unsafe-networks` and `--groups` restrict what the CA may sign (omitting `--unsafe-networks` disallows unsafe networks; omitting `--groups` allows any group).
- `sign` rejects networks outside the CA's limits, unsafe networks overlapping the overlay range, and lifetimes extending past the CA's expiry (by default, signed certificates expire one second before the CA).
- Use a unique keypair per host: certifying the same public key for two different overlay addresses lets another member confuse handshakes between them.
- For encrypted CA keys, `sign` prompts for the passphrase on the terminal (so `--ca-key -` can still read the key from stdin). For automation, pass `--passphrase-file` (reads the first line) to `ca --encrypt` and `sign`.
- Durations combine `<number><unit>` parts using `s`, `m`, `h`, `d`, `w`, `y` (e.g. `1y`, `1h30m`).
- Existing files are not overwritten without `--force`. Private keys are written with mode `0600`.
- Exit codes: `0` ok, `1` error or failed verification, `2` invalid arguments.
