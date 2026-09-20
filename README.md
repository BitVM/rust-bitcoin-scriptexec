
bitcoin-scriptexec
==================

A work-in-progress Bitcoin Script execution utility.

**DISCLAIMER: DO NOT EVER, EVER, TRY TO USE THIS CRATE FOR CONSENSUS PURPOSES !!**


# Status

This project is a work-in-progress mostly attempting to facilitate BitVM development.
It does not yet fully implement all opcodes, but as a library already gives you pretty
good insight into the internals of the execution in a step-wise manner.


# Usage

## Library: complete tapscript witnesses

`Exec::new_tapscript(options, transaction_template)` derives the script, initial
data stack, leaf hash, and optional annex from the selected transaction input's
script-path witness. Its BIP342 signature budget is 50 plus the serialized size
of that complete witness, including the script, control block, annex, item count,
and all item length prefixes. Every executed signature opcode with a nonempty
signature consumes 50 units, including a charge that makes execution fail.

The constructor accepts only structurally valid control blocks with the tapscript
leaf version and requires one prevout per transaction input. An explicitly
supplied `taproot_annex_scriptleaf` must match the witness-derived context; `None`
lets the constructor derive it. It does not validate the output commitment, the
transaction, or relay policy, and it does not resolve unsupported interpreter
behavior such as OP_SUCCESS. Execution options still apply, including experimental
features. It must not be used as a consensus validator.

`Exec::new` and `Exec::with_stack` remain available for executing explicit scripts
and fragments. Their historical signature budget uses only the serialized data
stack passed as `script_witness`, even when the transaction has a complete
witness; use `new_tapscript` when full witness budget accounting is required.

## CLI

You can simply use `cargo run` or build/intall the binary as follows:

```
# to build in debug mode
$ cargo build --locked
# to build in release (optimized) mode
$ cargo build --locked --release
# to install in ~/.cargo/bin
$ cargo install --locked --path .
```

### Usage

The CLI currently takes only a single argument: the path to the ASM script file:

```
# using the binary
$ btcexec <script.bs>
# using cargo run
$ cargo run -- <script.bs>
```

## WASM

There are wasm bindings provided. For API documentation, see the `src/wasm.rs`a file.

To build the WASM bindings, [install wasm-pack](https://rustwasm.github.io/wasm-pack/installer/)
and then run the following script:

```
./build-wasm.sh
```
