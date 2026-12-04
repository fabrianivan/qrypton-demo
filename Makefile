.PHONY: test examples bench wire polyglot-bench all

test:
	cargo test --release

examples:
	cargo run --release --example 01_zero_trust_vault
	cargo run --release --example 02_pq_double_ratchet_chat
	cargo run --release --example 03_encrypted_streaming_backup
	cargo run --release --example 04_firmware_root_of_trust
	cargo run --release --example 05_attack_simulator

bench:
	cargo run --release --bin bench

wire:
	cargo run --release --bin wire_report

polyglot-bench:
	./polyglot/bench_all.sh

all: test examples wire bench polyglot-bench
