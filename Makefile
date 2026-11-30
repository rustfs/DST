.PHONY: test lint fmt self-test determinism run-4x4 run-3x2 run-4x2

fmt:
	cargo fmt --all -- --check

lint:
	cargo clippy --workspace --all-targets -- -D warnings

test:
	cargo test --workspace

self-test:
	cargo run --release -p rustfs-dst-cli -- self-test

determinism:
	cargo run --release -p rustfs-dst-cli -- verify-determinism --topology 4x4 --seed 2026 --check-seed-diversity
	cargo run --release -p rustfs-dst-cli -- verify-determinism --topology 3x2 --seed 2026 --check-seed-diversity
	cargo run --release -p rustfs-dst-cli -- verify-determinism --topology 4x2 --seed 2026 --check-seed-diversity

run-4x4:
	cargo run --release -p rustfs-dst-cli -- run --scenario all --topology 4x4 --seeds 100

run-3x2:
	cargo run --release -p rustfs-dst-cli -- run --scenario all --topology 3x2 --seeds 100

run-4x2:
	cargo run --release -p rustfs-dst-cli -- run --scenario all --topology 4x2 --seeds 100
