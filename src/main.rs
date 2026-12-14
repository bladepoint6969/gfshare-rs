#![forbid(unsafe_code)]
#![deny(
    missing_copy_implementations,
    trivial_casts,
    trivial_numeric_casts,
    unused_import_braces,
    unused_qualifications,
    clippy::unwrap_used
)]

use std::{
    fs::File,
    io::{self, Read, Write, stdout},
    num::NonZeroU8,
    path::{Path, PathBuf},
};

use anyhow::Result;
use clap::{CommandFactory, Parser, error::ErrorKind};
use gfshare_core::{Decoder, Encoder};
use rand::RngExt;
use zeroize::Zeroizing;

const BUFFER_SIZE: usize = 0x8000;

#[derive(Debug, thiserror::Error)]
enum CombineError {
    #[error("{}: Bad filename. Input files must be called \"<name>.NNN\", where NNN is 001-255", .0.display())]
    BadFilename(PathBuf),
    #[error("{}: input files <name>.000 cannot work", .0.display())]
    ZeroFileName(PathBuf),
    #[error("Share number {0} was given more than once")]
    DuplicateShare(NonZeroU8),
    #[error("Insufficient input files. Minimum of two required.")]
    NotEnoughInput,
    #[error("File length mismatch between input files.")]
    LengthMismatch,
    #[error("Mismatch during file read")]
    ReadMismatch,
}

/// Parses a `u8` that must be at least 2.
fn parse_at_least_two(s: &str) -> Result<NonZeroU8, String> {
    let n: u8 = s.parse().map_err(|e| format!("{e}"))?;
    if n < 2 {
        return Err(format!("{n} is not in 2..=255"));
    }
    Ok(NonZeroU8::new(n).expect("n >= 2"))
}

#[derive(clap::Parser)]
#[command(author, version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand, Clone)]
enum Command {
    Split {
        /// The number of shares required to reconstruct the secret.
        #[arg(short, visible_short_alias = 'n', long, default_value_t = NonZeroU8::new(3).expect("3 is nonzero"), value_parser = parse_at_least_two)]
        threshold: NonZeroU8,

        /// The total number of shares to create.
        #[arg(short, long, visible_short_alias = 'm', default_value_t = NonZeroU8::new(5).expect("5 is nonzero"), value_parser = parse_at_least_two)]
        shares: NonZeroU8,

        /// The input file to split into shares.
        ///
        /// Pass "-" to read from standard input. In that case the output stem
        /// is required.
        #[arg()]
        input: PathBuf,

        /// The stem of the output files.
        ///
        /// Defaults to the input file name.
        ///
        /// The program will automatically add ".NNN" to the output stem for each share.
        #[arg()]
        output: Option<PathBuf>,
    },
    Combine {
        #[arg(short, long)]
        /// The filename to write the combined result to.
        ///
        /// If not provided, it is automatically created by stripping the
        /// last four characters off the first input file name
        output: Option<PathBuf>,

        #[arg()]
        /// The shares to recombine.
        ///
        /// Each input file must be the same length, and the filename must end in a
        /// number which will be taken to be the share number. I.E ".NNN".
        input: Vec<PathBuf>,
    },
}

fn do_split(
    shares: NonZeroU8,
    threshold: NonZeroU8,
    input: PathBuf,
    output_stem: &Path,
) -> Result<()> {
    let mut sharenrs: Vec<NonZeroU8> = vec![NonZeroU8::MIN; shares.get() as usize];
    let mut buffer = Zeroizing::new([0u8; BUFFER_SIZE]);
    let (mut input_file, size_hint): (Box<dyn Read>, usize) = if input == Path::new("-") {
        (Box::new(io::stdin().lock()), BUFFER_SIZE)
    } else {
        let file = File::open(input)?;
        let len = file.metadata()?.len().try_into().unwrap_or(usize::MAX);
        (Box::new(file), BUFFER_SIZE.min(len))
    };
    let mut out_files = Vec::new();
    let mut rng = rand::rng();
    for i in 0..shares.get() {
        let mut proposed: NonZeroU8 = rng.random();

        while sharenrs[..i as usize].contains(&proposed) {
            proposed = proposed.checked_add(1).unwrap_or(NonZeroU8::MIN);
        }
        sharenrs[i as usize] = proposed;
        out_files.push(File::create(format!(
            "{}.{proposed:03}",
            output_stem.display()
        ))?);
    }
    let mut encoder = Encoder::new(size_hint, threshold, sharenrs.clone())?;

    loop {
        let bytes_read = read_full(&mut input_file, &mut *buffer)?;
        if bytes_read == 0 {
            break;
        }

        encoder.set_secret(&buffer[..bytes_read], &mut rng);
        for (i, share) in sharenrs.iter().enumerate() {
            encoder.share_to_buf(*share, &mut *buffer)?;
            let out = out_files.get_mut(i).expect("Out file should exist");
            out.write_all(&buffer[..bytes_read])?;
        }
    }

    Ok(())
}

/// Reads until `buf` is full or the reader reaches EOF, retrying on short reads.
///
/// Returns the number of bytes read, which is less than `buf.len()` only at EOF.
fn read_full(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Extracts the share number from a `<name>.NNN` path.
///
/// `NNN` must be exactly three ASCII digits in the range 001-255, and `<name>`
/// must not be empty.
fn parse_share_nr(path: &Path) -> Result<NonZeroU8, CombineError> {
    let bad = || CombineError::BadFilename(path.to_owned());
    let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(bad)?;
    let (stem, digits) = name.rsplit_once('.').ok_or_else(bad)?;
    if stem.is_empty() || digits.len() != 3 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    match digits.parse::<u8>() {
        Ok(0) => Err(CombineError::ZeroFileName(path.to_owned())),
        Ok(n) => Ok(NonZeroU8::new(n).expect("zero handled above")),
        Err(_) => Err(bad()),
    }
}

/// Validates every input filename and returns the share numbers, in input order.
fn check_filenames(inputs: &[PathBuf]) -> Result<Vec<NonZeroU8>, CombineError> {
    if inputs.len() < 2 {
        return Err(CombineError::NotEnoughInput);
    }
    let mut sharenrs: Vec<NonZeroU8> = Vec::with_capacity(inputs.len());
    for file in inputs {
        let nr = parse_share_nr(file)?;
        if sharenrs.contains(&nr) {
            return Err(CombineError::DuplicateShare(nr));
        }
        sharenrs.push(nr);
    }
    Ok(sharenrs)
}

fn do_combine(output_file: &Path, input_files: &[PathBuf], sharenrs: Vec<NonZeroU8>) -> Result<()> {
    let mut len1 = 0;
    let mut files = Vec::new();

    let mut outfile: Box<dyn Write> = if output_file == Path::new("-") {
        Box::new(stdout())
    } else {
        Box::new(File::create(output_file)?)
    };
    for (i, filename) in input_files.iter().enumerate() {
        let file = File::open(filename)?;
        let len = file.metadata()?.len();
        if i == 0 {
            len1 = len;
        } else if len1 != len {
            return Err(CombineError::LengthMismatch.into());
        }
        files.push(file);
    }

    let mut decoder = Decoder::new(BUFFER_SIZE, sharenrs.clone())?;
    let mut buffer = Zeroizing::new([0u8; BUFFER_SIZE]);
    loop {
        let bytes_read = read_full(&mut files[0], &mut *buffer)?;
        if bytes_read == 0 {
            break;
        }
        decoder.give_share(sharenrs[0], &*buffer)?;
        for i in 1..files.len() {
            let bytes_read_2 = read_full(&mut files[i], &mut *buffer)?;
            if bytes_read != bytes_read_2 {
                return Err(CombineError::ReadMismatch.into());
            }
            decoder.give_share(sharenrs[i], &*buffer)?;
        }
        decoder.extract_to_buf(&mut *buffer)?;
        outfile.write_all(&buffer[..bytes_read])?;
    }
    outfile.flush()?;

    Ok(())
}

fn main() -> Result<()> {
    let args = Cli::parse();

    match args.command {
        Command::Split {
            threshold,
            shares,
            input,
            output,
        } => {
            if threshold > shares {
                Cli::command()
                    .find_subcommand_mut("split")
                    .expect("split subcommand")
                    .error(
                        ErrorKind::ValueValidation,
                        format!(
                            "threshold ({threshold}) cannot exceed the number of shares ({shares})"
                        ),
                    )
                    .exit();
            }
            let output_stem = match output {
                Some(output) => output,
                None if input == Path::new("-") => {
                    Cli::command()
                        .find_subcommand_mut("split")
                        .expect("split subcommand")
                        .error(
                            ErrorKind::MissingRequiredArgument,
                            "An output stem is required when reading from stdin",
                        )
                        .exit();
                }
                None => input.clone(),
            };
            do_split(shares, threshold, input, &output_stem)
        }
        Command::Combine { output, input } => {
            let sharenrs = check_filenames(&input)?;

            // Validated above: every input is `<name>.NNN`, so this strips the `.NNN`.
            let output = output.unwrap_or_else(|| input[0].with_extension(""));

            do_combine(&output, &input, sharenrs)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn nr(name: &str) -> Result<NonZeroU8, CombineError> {
        parse_share_nr(Path::new(name))
    }

    #[test]
    fn accepts_valid_names() {
        assert_eq!(nr("secret.001").unwrap().get(), 1);
        assert_eq!(nr("dir/secret.tar.gz.255").unwrap().get(), 255);
        assert_eq!(nr("x.029").unwrap().get(), 29);
    }

    #[test]
    fn rejects_bad_names() {
        for name in [
            "secret",
            "secret.",
            "secret.1",
            "secret.12",
            "secret.1234",
            "secret.+29",
            "secret.-29",
            "secret.0x1",
            "secret.1 2",
            "secret.256",
            "secret.999",
            ".123",
            "secret.12a",
            "secret.١٢٣",
        ] {
            assert!(
                matches!(nr(name), Err(CombineError::BadFilename(_))),
                "{name} should be a bad filename"
            );
        }
    }

    #[test]
    fn rejects_zero_share() {
        assert!(matches!(
            nr("secret.000"),
            Err(CombineError::ZeroFileName(_))
        ));
    }

    #[test]
    fn check_filenames_rules() {
        let p = |v: &[&str]| v.iter().map(PathBuf::from).collect::<Vec<_>>();
        assert!(matches!(
            check_filenames(&p(&["a.001"])),
            Err(CombineError::NotEnoughInput)
        ));
        assert!(matches!(
            check_filenames(&p(&["a.001", "b.001"])),
            Err(CombineError::DuplicateShare(n)) if n.get() == 1
        ));
        let nrs = check_filenames(&p(&["a.007", "a.200"])).unwrap();
        assert_eq!(nrs.iter().map(|n| n.get()).collect::<Vec<_>>(), [7, 200]);
    }

    #[test]
    fn read_full_retries_short_reads() {
        struct OneByte<'a>(&'a [u8]);
        impl Read for OneByte<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = self.0.len().min(1).min(buf.len());
                buf[..n].copy_from_slice(&self.0[..n]);
                self.0 = &self.0[n..];
                Ok(n)
            }
        }
        let mut buf = [0u8; 8];
        assert_eq!(read_full(&mut OneByte(b"abcdef"), &mut buf).unwrap(), 6);
        assert_eq!(&buf[..6], b"abcdef");
    }
}
