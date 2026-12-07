# typed-data-check

See what token grant an EIP-712 signature request really asks for before a wallet signs it.

[![Checks](https://github.com/bde-labs/typed-data-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/typed-data-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

```sh
# Run once without installing
uvx --from git+https://github.com/bde-labs/typed-data-check typed-data-check --chain-id 1 --now 1700000000 request.json

# Or install the command
pipx install git+https://github.com/bde-labs/typed-data-check

# Or run from a clone
git clone https://github.com/bde-labs/typed-data-check.git && cd typed-data-check
python3 -B -m typed_data_check --chain-id 1 --now 1700000000 samples/permit-ok.json
bash check    # unit tests plus the sample runs
```

Exit 0:

```console
$ python3 -B -m typed_data_check --chain-id 1 --now 1700000000 samples/permit-ok.json
grant 1: Permit: spender 0x2222222222222222222222222222222222222222, token 0x1111111111111111111111111111111111111111, amount 1000000, deadline 1700000600
summary: 0 findings, 1 grants
```

Exit 1:

```console
$ python3 -B -m typed_data_check --now 1700000000 samples/grant-bad.json
unlimited: grant 1: amount is the maximum of uint256
long-lived: grant 1: deadline is 100000 seconds after --now, above the window 3600
grant 1: Permit: spender 0x2222222222222222222222222222222222222222, token 0x1111111111111111111111111111111111111111, amount 115792089237316195423570985008687907853269984665640564039457584007913129639935, deadline 1700100000
summary: 2 findings, 1 grants
```

## Details

Use synthetic data only, with made-up addresses such as `0x1111...`.
From this directory run:

```sh
python3 -B -m typed_data_check.cli --chain-id 1 --now 1700000000 samples/permit-ok.json
```

The tool reads request text only. It does no hashing, signing, RPC, network or clock reads. It passes no judgment on any token or spender. Integer values can use decimal or hexadecimal strings, including negative values for signed types. Duplicate JSON keys keep the last value. A struct type reached again on its own message path is reported, not followed. Witness structs are never decoded.

The closed grant table contains Permit, PermitSingle, PermitBatch, PermitTransferFrom, PermitBatchTransferFrom, PermitWitnessTransferFrom, PermitBatchWitnessTransferFrom, TransferWithAuthorization and ReceiveWithAuthorization.

Exit 0 means no findings, 1 means findings, and 2 means an input or command-line error. Supply `--now` when a request produces a grant. `--max-window` defaults to 3600 seconds.

## Contributing

Report bugs and false positives at https://github.com/bde-labs/typed-data-check/issues. Ask questions and propose rules at https://github.com/bde-labs/typed-data-check/discussions. Run `bash check` before you open a pull request.
