#!/bin/sh
set -eu

dalek=$(cargo tree --locked --invert curve25519-dalek --depth 0 --prefix none --color never)
if [ "$dalek" != 'curve25519-dalek v4.1.3' ]; then
    printf '%s\n' 'Review the Dalek backend check before changing the locked version.' >&2
    exit 1
fi

configuration=$(cargo rustc --locked --release --package curve25519-dalek@4.1.3 --lib -- --print=cfg)
# Dalek 4.1.3 includes its AVX-512 backend only with the nightly cfg.
if printf '%s\n' "$configuration" | grep -Fxq 'nightly' ||
    ! printf '%s\n' "$configuration" | grep -E '^curve25519_dalek_backend="(serial|fiat|simd)"$'; then
    printf '%s\n' 'Build Dalek 4.1.3 with a supported stable backend.' >&2
    exit 1
fi
