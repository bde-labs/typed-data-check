# typed-data-check

Use synthetic data only, with made-up addresses such as `0x1111...`.
From this directory run:

```sh
python3 -B -m typed_data_check.cli --chain-id 1 --now 1700000000 samples/permit-ok.json
```

The tool reads request text only. It does no hashing, signing, RPC, network or clock reads. It passes no judgment on any token or spender. Integer values can use decimal or hexadecimal strings, including negative values for signed types. Duplicate JSON keys keep the last value. A struct type reached again on its own message path is reported, not followed. Witness structs are never decoded.

The closed grant table contains Permit, PermitSingle, PermitBatch, PermitTransferFrom, PermitBatchTransferFrom, PermitWitnessTransferFrom, PermitBatchWitnessTransferFrom, TransferWithAuthorization and ReceiveWithAuthorization.

Exit 0 means no findings, 1 means findings, and 2 means an input or command-line error. Supply `--now` when a request produces a grant. `--max-window` defaults to 3600 seconds.
