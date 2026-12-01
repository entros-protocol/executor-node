# Contributing

Thank you for looking at Entros.

**Do not report security problems here.** Read [SECURITY.md](SECURITY.md) first.

## Before you start

Changes in this repository maintain the Solana devnet browser gateway. Preserve public request and response contracts.
Discuss changes to a public interface before editing.

## Pull requests

Open your pull request against `develop`. `main` is the release branch.

Keep one logical change per pull request. A smaller pull request gets reviewed sooner
and is easier to reason about against on-chain state.

Say what changed and how to test it. Commit style and branch naming are yours to
choose.

## Before you open a pull request

Run the checks for the language you touched.

**Rust**

```bash
cargo fmt --all --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
sh scripts/verify-dalek-backend.sh
cargo build --locked --release
cargo audit
```

The dependency check verifies the compiled Dalek backend. The deployment image runs the same check.

**Scoring signer**

```bash
cd scripts
npm ci
npm run test:sign-scoring
```

A pull request that fails any of these will not be merged.

## Standards we hold

- No `unwrap()` in production Rust paths. Handle the error.
- No `any` and no `@ts-ignore` in TypeScript. Strict mode stays on.
- Never commit a keypair, a `.env` file, a build artifact or `node_modules/`.

## Verification data

Use fixtures for tests and examples. Keep credentials and user evidence out of reports and repository files.
Review the maintained [browser verification notice](https://entros.io/privacy) for data handling details.

## Licence

By contributing you agree that your contribution is licensed under the same terms as
this repository.
