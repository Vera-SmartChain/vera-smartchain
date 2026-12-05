# Sentry nodes: keeping a validator's address private

Validators find each other through signed address announcements, and any peer receives them.
This is open discovery, as in most public networks. A validator that does not want its address
known runs behind one or more **sentry nodes**: ordinary full nodes that face the network, while
the validator talks only to them.

```
network ── sentry (public full node) ── validator (private)
```

## Sentry

An ordinary node, without `--validator` and without a key. Nothing special to configure:

```
vera_node --data-dir <dir> --genesis testnet-genesis.json --seed-peers <network seeds>
```

## Validator

```
vera_node --validator --key-file <file> ... --private-peering --seed-peers <sentry1:26656>,<sentry2:26656>
```

On a validator installed with `vera-join`, add the options in a systemd override, which
upgrades and re-running `vera-join` do not overwrite:

```
sudo systemctl edit vera-validator
```

```
[Service]
ExecStart=
ExecStart=/usr/local/bin/vera_node --validator --data-dir /var/lib/vera/data --genesis /etc/vera/testnet-genesis.json --key-file /etc/vera/validator_key.hex --private-peering --seed-peers <sentry1:26656>,<sentry2:26656>
```

Copy the current `ExecStart` from `systemctl cat vera-validator` and change only the peering options.
Then `sudo systemctl restart vera-validator` and check the log for the `Private peering` line.

With `--private-peering` the validator never announces its address, does not dial the
validators it hears about, and connects only to `--seed-peers`. The node refuses to start with
the option and no seed peers, and prints `Private peering` at startup. Check that line: an option
typed wrongly is reported as `Unknown option ... ignored`, and the node then announces itself.

## What you still have to do

- **Firewall.** Allow the validator's P2P port (26656) only from the sentries. The option stops
  announcements; it does not close the port.
- **Two sentries** on different hosts, so that one failure does not take the validator offline.
- **A new address.** An address already announced was seen by peers. Move to a new IP after
  enabling this if the old one must not be known.
