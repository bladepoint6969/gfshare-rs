# gfshare

[![Latest Version]][crates.io] ![License] [![CI]][CI workflow]

A Rust implementation of Shamir's Secret Sharing Scheme over GF(2^8), based on
[libgfshare](https://github.com/kinnison/libgfshare) (the
[Debian packaging](https://salsa.debian.org/debian/libgfshare) is also
available). A secret is split into
`n` shares, any `t` of which can recover it. Fewer than `t` shares reveal
nothing about the secret.

Share files are intended to be compatible with libgfshare's `gfsplit` and
`gfcombine` tools.

This repository contains two crates:

| Crate | Path | Description |
| --- | --- | --- |
| `gfshare-core` | `gfshare-core/` | The library: `Encoder` and `Decoder` types. |
| `gfshare` | `/` | The command line tool, built on `gfshare-core`. |

## Command line usage

Install the tool:

```sh
cargo install gfshare
```

Split a file into 5 shares, any 3 of which can recover it (the defaults):

```sh
gfshare split secret.txt
# creates secret.txt.NNN for each share, where NNN is 001-255
```

Choose the threshold and number of shares, and the output name:

```sh
gfshare split --threshold 2 --shares 4 secret.txt out/key
# creates out/key.NNN
```

Recombine from any sufficient set of shares:

```sh
gfshare combine secret.txt.017 secret.txt.102 secret.txt.230
```

If `--output` is not given, `combine` writes to the first input file name with
the last four characters (`.NNN`) removed. All shares must be the same length
and have names ending in `.NNN`, where `NNN` is the share number from 001 to
255. A share numbered `000` cannot be used.

Run `gfshare <command> --help` for all options.

## Library usage

```sh
cargo add gfshare-core
```

```rust
use std::num::NonZeroU8;

use gfshare_core::{Decoder, Encoder};

fn main() -> Result<(), gfshare_core::Error> {
    let secret = b"attack at dawn";
    let nr = |n: u8| NonZeroU8::new(n).expect("share numbers are nonzero");
    let sharenrs = vec![nr(1), nr(2), nr(3), nr(4), nr(5)];

    // Split into 5 shares, any 3 of which recover the secret.
    let mut encoder = Encoder::new(secret.len(), nr(3), sharenrs.clone())?;
    encoder.set_secret(secret, &mut rand::rng());

    // Recombine from shares 2, 4 and 5.
    let used = vec![nr(2), nr(4), nr(5)];
    let mut decoder = Decoder::new(secret.len(), used.clone())?;
    for n in used {
        decoder.give_share(n, &encoder.get_share(n)?)?;
    }
    assert_eq!(&decoder.extract()?[..], secret);
    Ok(())
}
```

## Development

Assuming Rust and [pre-commit](https://pre-commit.com) are installed:

```sh
git clone https://github.com/bladepoint6969/gfshare-rs.git
cd gfshare-rs
pre-commit install --install-hooks
pre-commit install --hook-type commit-msg
cargo test --workspace
```

Commit messages must follow the
[Conventional Commits](https://www.conventionalcommits.org) format.

## License

Released under the [MIT license](LICENSE). This project is derived from
libgfshare, copyright Daniel Silverstone, Simon McVittie and Scott James
Remnant, and keeps their copyright notices. The original source is at
<https://github.com/kinnison/libgfshare>, and Debian's copy, which lists these
copyright holders in `debian/copyright`, is at
<https://salsa.debian.org/debian/libgfshare>.

libgfshare was itself heavily inspired by Mark D. Wooding's catacomb library.

[crates.io]: https://crates.io/crates/gfshare
[License]: https://img.shields.io/crates/l/gfshare.svg?
[Latest Version]: https://img.shields.io/crates/v/gfshare.svg?
[CI]: https://github.com/bladepoint6969/gfshare-rs/actions/workflows/ci.yml/badge.svg
[CI workflow]: https://github.com/bladepoint6969/gfshare-rs/actions/workflows/ci.yml
