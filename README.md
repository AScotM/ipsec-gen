# IPsec Gen 2.0 — Lunar Tunnel Engine

Standalone Linux configuration generator for Libreswan IKEv2 site-to-site tunnels.

**Target: Go 1.27.** Standard library only. GPL-3.0.

## Build

```sh
go build -o ipsec-gen main.go
```

## Generate

Use a private staging directory under a trusted home directory. All ancestors must be owned by root or the effective user and must not be group/world writable. Consequently `/tmp` is not accepted as an output directory.

```sh
mkdir -m 700 staging
./ipsec-gen generate-psk --output staging/tunnel.psk
./ipsec-gen generate --local-public-ip 192.0.2.10 \
  --remote-public-ip 198.51.100.10 --local-subnet 10.10.0.0/24 \
  --remote-subnet 10.20.0.0/24 --connection-name lab \
  --output-dir staging --psk-file staging/tunnel.psk
```

Addresses are documentation examples. Substitute actual endpoints and networks. The peer must use the same PSK and compatible proposals. Distribute credentials securely.

Outputs are `lab.conf` and `lab.secrets`, not replacements for the global configuration. Secrets are written with mode 0600. The random key generator uses 48 bytes of cryptographic randomness encoded as base64. Supplied keys are restricted to printable non-space ASCII excluding quotes and backslashes; length alone does not establish entropy.

Use `validate` instead of `generate` or add `--dry-run` to inspect parameters and destination without writing. Both require PSK input. `--overwrite` explicitly permits replacing existing fragments; private backups are created unless `--skip-backup` is supplied. `--print-json` emits a redacted report. `--no-color` disables ANSI styling.

## Diagnostics

```sh
./ipsec-gen doctor
./ipsec-gen self-test
```

## Deployment boundary

The utility stages files only. Review the installed Libreswan version's syntax, validate with its native parser, configure appropriate include directives for both fragments, check SELinux labels and firewall/routing policy, and activate manually. Automatic service restart is deliberately disabled. No VPN connectivity or native parser validation is performed by this utility.

Each file is replaced atomically, but the pair is not a crash-atomic transaction. Rollback is best effort. Directory locking coordinates cooperating instances only. Trusted-directory checks are not descriptor-relative confinement. Existing ownership, ACLs and SELinux labels are not preserved. Backups contain secrets; protect and retire them appropriately. IPv6 input validation does not guarantee backend interoperability.
