.PHONY: test examples bench bench-json wire polyglot-bench charts all

test:
	cargo test --release

examples:
	cargo run --release --example 01_zero_trust_vault
	cargo run --release --example 02_pq_double_ratchet_chat
	cargo run --release --example 03_encrypted_streaming_backup
	cargo run --release --example 04_firmware_root_of_trust
	cargo run --release --example 05_attack_simulator
	cargo run --release --example 06_password_vault_and_auth

wire:
	cargo run --release --bin wire_report

bench:
	cargo run --release --bin bench

bench-json:
	cargo run --release --bin bench_json

polyglot-bench:
	./polyglot/bench_all.sh

charts: bench-json polyglot-bench
	python3 scripts/generate_charts.py

all: test examples wire bench charts
