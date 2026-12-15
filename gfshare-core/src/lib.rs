//! A Rust implementation of `libgfshare`, a library for Shamir's Secret Sharing Scheme (SSSS).

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    missing_copy_implementations,
    missing_debug_implementations,
    missing_docs,
    trivial_casts,
    trivial_numeric_casts,
    unused_import_braces,
    unused_qualifications,
    clippy::unwrap_used
)]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::num::NonZeroU8;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

static LOGS: [u8; 256] = {
    let mut logs = [0u8; 256];
    let mut x: u32 = 1;
    let mut i = 0;
    while i < 255 {
        logs[x as usize] = i;
        x = x.wrapping_mul(2);
        if x >= 256 {
            x ^= 0x11d;
        }
        i += 1;
    }
    logs
};

static EXPS: [u8; 510] = {
    let mut exps = [0u8; 256];
    let mut x: u32 = 1;
    let mut i = 0;
    while i < 255 {
        exps[i] = x as u8;
        x = x.wrapping_mul(2);
        if x >= 256 {
            x ^= 0x11d;
        }
        i += 1;
    }
    let mut long_exps = [0u8; 510];
    i = 0;
    while i < 510 {
        long_exps[i] = exps[i % 255];
        i += 1;
    }
    long_exps
};

/// Minimum number of byte multiplications for which building a 256-entry
/// multiply table beats per-byte log/exp lookups.
const MUL_TABLE_MIN_WORK: usize = 256;

/// Multiplies bytes by a fixed, non-zero field element given by its log.
///
/// The strategy is chosen once, in [`Scaler::new`], so there is no per-byte
/// decision. Neither strategy branches on the data.
// Short-lived and stack-only; boxing the table would add an allocation per call.
#[allow(clippy::large_enum_variant)]
enum Scaler {
    /// `table[b]` is `b * factor`. Costs 255 lookups to build.
    Table([u8; 256]),
    /// The log of the factor. Two lookups and a mask per byte.
    LogExp(usize),
}

impl Scaler {
    /// `factor_log` is the log of the factor (0..=254). `work` is the total
    /// number of bytes that will be multiplied with this scaler.
    fn new(factor_log: usize, work: usize) -> Self {
        if work < MUL_TABLE_MIN_WORK {
            return Self::LogExp(factor_log);
        }
        let mut table = [0u8; 256];
        // `table[0]` stays 0, which is the correct product.
        for (b, m) in table.iter_mut().enumerate().skip(1) {
            *m = EXPS[factor_log + LOGS[b] as usize];
        }
        Self::Table(table)
    }

    /// With `SCALE_DST`, computes `dst[k] = dst[k] * factor ^ src[k]`.
    /// Otherwise computes `dst[k] ^= src[k] * factor`.
    fn mul_xor<const SCALE_DST: bool>(&self, dst: &mut [u8], src: &[u8]) {
        match self {
            Self::Table(table) => Self::run::<SCALE_DST>(dst, src, |b| table[b as usize]),
            Self::LogExp(log) => Self::run::<SCALE_DST>(dst, src, |b| {
                // `LOGS[0]` is a placeholder, so mask the result to 0 when `b` is 0.
                EXPS[log + LOGS[b as usize] as usize] & u8::from(b != 0).wrapping_neg()
            }),
        }
    }

    #[inline(always)]
    fn run<const SCALE_DST: bool>(dst: &mut [u8], src: &[u8], mul: impl Fn(u8) -> u8) {
        for (d, &s) in dst.iter_mut().zip(src) {
            if SCALE_DST {
                *d = mul(*d) ^ s;
            } else {
                *d ^= mul(s);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, thiserror::Error)]
/// An error type for the SSSS encoder and decoder.
pub enum Error {
    #[error("Invalid threshold {0} for {1} shares")]
    /// An error indicating that the threshold is invalid for the given number of shares.
    InvalidThreshold(NonZeroU8, usize),
    #[error("Secret length mismatch: expected {0}, got {1}")]
    /// An error indicating that the secret length does not match the expected length.
    SecretLengthMismatch(usize, usize),
    #[error("Invalid share number {0}")]
    /// An error indicating that the share number is invalid.
    InvalidShareNumber(NonZeroU8),
    #[error("Invalid buffer size: expected {0}, got {1}")]
    /// An error indicating that a provided output buffer is too small.
    BufferTooSmall(usize, usize),
    #[error("Duplicate share numbers")]
    /// An error indicating that the provided share numbers contain a duplicate.
    DuplicateShareNumber,
}

/// Returns an error if any share number appears more than once.
///
/// Share numbers are non-zero bytes, so a fixed-size table avoids allocating.
fn ensure_unique(sharenrs: &[NonZeroU8]) -> Result<(), Error> {
    let mut seen = [false; 256];
    for nr in sharenrs {
        let slot = &mut seen[nr.get() as usize];
        if *slot {
            return Err(Error::DuplicateShareNumber);
        }
        *slot = true;
    }
    Ok(())
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
/// A Shamir's Secret Sharing Scheme (SSSS) encoder.
pub struct Encoder {
    size: usize,
    threshold: NonZeroU8,
    sharenrs: Vec<NonZeroU8>,
    coeffs: Vec<u8>, // threshold * size
}

/// Hand-written so that the coefficients (which contain the secret) never appear in logs.
impl core::fmt::Debug for Encoder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Encoder")
            .field("size", &self.size)
            .field("threshold", &self.threshold)
            .field("sharenrs", &self.sharenrs)
            .finish_non_exhaustive()
    }
}

impl Encoder {
    /// Creates a new `Encoder` with the given parameters.
    ///
    /// Returns an error if `threshold` exceeds the number of shares or if
    /// `sharenrs` contains duplicates.
    pub fn new(size: usize, threshold: NonZeroU8, sharenrs: Vec<NonZeroU8>) -> Result<Self, Error> {
        ensure_unique(&sharenrs)?;
        if threshold.get() as usize > sharenrs.len() {
            return Err(Error::InvalidThreshold(threshold, sharenrs.len()));
        }
        Ok(Self {
            size,
            threshold,
            sharenrs,
            coeffs: vec![0u8; threshold.get() as usize * size],
        })
    }

    /// Provide a secret to the encoder. (this re-scrambles the coefficients)
    pub fn set_secret(&mut self, secret: &[u8], rng: &mut impl rand_core::CryptoRng) {
        let Ok(()) = self.try_set_secret(secret, rng);
    }

    /// Provide a secret to the encoder, using a fallible RNG. (this
    /// re-scrambles the coefficients)
    ///
    /// This is the fallible counterpart of [`set_secret`](Self::set_secret),
    /// for RNGs such as OS entropy sources that can fail.
    ///
    /// # Errors
    ///
    /// Returns the RNG's error if it fails to produce random bytes. In that
    /// case all coefficients are zeroed, so no part of the previous or new
    /// secret is retained. The encoder is then in an unusable state: it will
    /// still produce shares, but they are shares of an all-zero secret. Call
    /// `set_secret` or `try_set_secret` again successfully before extracting
    /// any shares.
    pub fn try_set_secret<R: rand_core::TryCryptoRng>(
        &mut self,
        secret: &[u8],
        rng: &mut R,
    ) -> Result<(), R::Error> {
        if secret.len() != self.size {
            self.size = secret.len();
            self.coeffs.zeroize();
            self.coeffs
                .resize(self.threshold.get() as usize * self.size, 0);
        }
        let count = (self.threshold.get() as usize - 1) * self.size;
        if let Err(e) = rng.try_fill_bytes(&mut self.coeffs[..count]) {
            // Zero in place. `Vec::zeroize` would also truncate to length 0,
            // leaving `coeffs` out of step with `size`.
            self.coeffs.as_mut_slice().zeroize();
            return Err(e);
        }
        self.coeffs[count..count + self.size].copy_from_slice(secret);
        Ok(())
    }

    /// Extract a share from the context. The share number must be one of the share numbers provided to the encoder.
    ///
    /// `share_nr` is the number of the share you want.
    pub fn share_to_buf(&self, share_nr: NonZeroU8, share: &mut [u8]) -> Result<(), Error> {
        if share.len() < self.size {
            return Err(Error::BufferTooSmall(self.size, share.len()));
        }
        let Some(share_nr) = self.sharenrs.iter().find(|&n| n == &share_nr) else {
            return Err(Error::InvalidShareNumber(share_nr));
        };
        let share = &mut share[..self.size];
        share.fill(0);
        if self.size == 0 {
            return Ok(());
        }
        let ilog = LOGS[share_nr.get() as usize] as usize;
        let rounds = self.threshold.get() as usize - 1;
        let scaler = Scaler::new(ilog, rounds * self.size);
        let mut coeffs = self.coeffs.chunks_exact(self.size);
        share.copy_from_slice(coeffs.next().expect("threshold is at least 1"));

        for coeff in coeffs.take(rounds) {
            scaler.mul_xor::<true>(share, coeff);
        }

        Ok(())
    }

    /// Extract a share from the context. The share number must be one of the share numbers provided to the encoder.
    ///
    /// `share_nr` is the number of the share you want.
    pub fn get_share(&self, share_nr: NonZeroU8) -> Result<Vec<u8>, Error> {
        let mut share = vec![0u8; self.size];
        self.share_to_buf(share_nr, &mut share)?;

        Ok(share)
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
/// A Shamir's Secret Sharing Scheme (SSSS) decoder.
pub struct Decoder {
    size: usize,
    sharenrs: Vec<NonZeroU8>,
    shares: Vec<u8>, // sharenrs.len() * size
}

/// Hand-written so that the buffered shares never appear in logs.
impl core::fmt::Debug for Decoder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Decoder")
            .field("size", &self.size)
            .field("sharenrs", &self.sharenrs)
            .finish_non_exhaustive()
    }
}

impl Decoder {
    /// Creates a new `Decoder` with the given parameters.
    ///
    /// Returns an error if `sharenrs` contains duplicates.
    pub fn new(size: usize, sharenrs: Vec<NonZeroU8>) -> Result<Self, Error> {
        ensure_unique(&sharenrs)?;
        let share_size = sharenrs.len() * size;
        Ok(Self {
            size,
            sharenrs,
            shares: vec![0u8; share_size],
        })
    }

    /// Inform the decoder a change in share indexes
    ///
    /// Returns an error if `sharenrs` contains duplicates, in which case the
    /// decoder is left unchanged.
    pub fn new_shares(&mut self, sharenrs: Vec<NonZeroU8>) -> Result<(), Error> {
        ensure_unique(&sharenrs)?;
        self.sharenrs = sharenrs;
        self.shares.zeroize();
        self.shares.resize(self.sharenrs.len() * self.size, 0);
        Ok(())
    }

    /// Provide a share context with one of the shares.
    pub fn give_share(&mut self, share_nr: NonZeroU8, share: &[u8]) -> Result<(), Error> {
        if share.len() != self.size {
            return Err(Error::SecretLengthMismatch(self.size, share.len()));
        }
        let Some(share_nr) = self.sharenrs.iter().position(|&n| n == share_nr) else {
            return Err(Error::InvalidShareNumber(share_nr));
        };
        let start_idx = share_nr * self.size;
        self.shares[start_idx..start_idx + self.size].copy_from_slice(share);
        Ok(())
    }

    /// Extract the secret by interpolation of the shares.
    pub fn extract_to_buf(&self, secret: &mut [u8]) -> Result<(), Error> {
        if secret.len() < self.size {
            return Err(Error::BufferTooSmall(self.size, secret.len()));
        }
        let secret = &mut secret[..self.size];
        secret.fill(0);
        for (i_idx, i) in self.sharenrs.iter().enumerate() {
            let mut l1_top = 0;
            let mut l1_bottom = 0;

            for j in self.sharenrs.iter() {
                if i == j {
                    continue;
                }

                l1_top += LOGS[j.get() as usize] as u16;
                if l1_top >= 0xff {
                    l1_top -= 0xff;
                }
                l1_bottom += LOGS[(i.get() ^ j.get()) as usize] as u16;
                if l1_bottom >= 0xff {
                    l1_bottom -= 0xff;
                }
            }
            if l1_bottom > l1_top {
                l1_top += 0xff;
            }
            l1_top -= l1_bottom;

            let scaler = Scaler::new(l1_top as usize, self.size);
            let share = &self.shares[self.size * i_idx..][..self.size];
            scaler.mul_xor::<false>(secret, share);
        }

        Ok(())
    }

    /// Extract the secret by interpolation of the shares.
    pub fn extract(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut secret = Zeroizing::new(vec![0u8; self.size]);

        self.extract_to_buf(&mut secret)?;

        Ok(secret)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    extern crate std;

    use crate::{Decoder, EXPS, Encoder, LOGS};
    use alloc::{format, vec, vec::Vec};
    use core::num::NonZeroU8;

    struct BadRng;
    #[derive(Debug, Clone, Copy)]
    struct MyRngErr;

    impl core::fmt::Display for MyRngErr {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            core::fmt::Debug::fmt(self, f)
        }
    }

    impl core::error::Error for MyRngErr {}

    impl rand_core::TryRng for BadRng {
        type Error = MyRngErr;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Err(MyRngErr)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Err(MyRngErr)
        }

        fn try_fill_bytes(&mut self, _dst: &mut [u8]) -> Result<(), Self::Error> {
            Err(MyRngErr)
        }
    }

    impl rand_core::TryCryptoRng for BadRng {}

    struct FixedRng;

    impl rand_core::TryRng for FixedRng {
        type Error = core::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(0xdeadbeef)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(0xdeadbeefdeadbeef)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            dst.fill(0xbe);
            Ok(())
        }
    }

    impl rand_core::TryCryptoRng for FixedRng {}

    fn nz(x: u8) -> NonZeroU8 {
        NonZeroU8::new(x).expect("non-zero share number")
    }

    #[test]
    fn test_static_equalities() {
        for i in 0..255 {
            assert_eq!(LOGS[EXPS[i] as usize], i as u8);
            assert_eq!(LOGS[EXPS[i + 255] as usize], i as u8);
            assert_eq!(EXPS[i], EXPS[i + 255]);
        }
        for i in 1..=255 {
            assert_eq!(EXPS[LOGS[i] as usize], i as u8);
            assert_eq!(EXPS[LOGS[i] as usize + 255], i as u8);
        }
    }

    #[test]
    fn test_round_trip() {
        let secret = b"hello world \x00\xff";
        let nrs: Vec<_> = [1u8, 7, 20, 200, 255].into_iter().map(nz).collect();
        let mut enc = Encoder::new(secret.len(), nz(3), nrs.clone()).expect("valid encoder");
        enc.set_secret(secret, &mut rand::rng());
        let shares: Vec<_> = nrs
            .iter()
            .map(|&n| enc.get_share(n).expect("known share number"))
            .collect();

        // Any 3 of the 5 shares, in any order, recover the secret.
        for combo in [[0usize, 1, 2], [2, 3, 4], [0, 3, 4], [4, 1, 0]] {
            let mut dec = Decoder::new(secret.len(), combo.iter().map(|&i| nrs[i]).collect())
                .expect("unique share numbers");
            for &i in &combo {
                dec.give_share(nrs[i], &shares[i])
                    .expect("known share number");
            }
            assert_eq!(*dec.extract().unwrap(), secret);
        }

        // Empty slots (`None`) are skipped.
        let mut dec =
            Decoder::new(secret.len(), vec![nrs[0], nrs[2], nrs[4]]).expect("unique share numbers");
        for i in [0, 2, 4] {
            dec.give_share(nrs[i], &shares[i])
                .expect("known share number");
        }
        assert_eq!(*dec.extract().unwrap(), secret);
    }

    /// Builds a decoder holding every share of a 3-of-5 split of `secret`.
    fn decoder_for(secret: &[u8]) -> Decoder {
        let nrs: Vec<_> = [1u8, 7, 20, 200, 255].into_iter().map(nz).collect();
        let mut enc = Encoder::new(secret.len(), nz(3), nrs.clone()).expect("valid encoder");
        enc.set_secret(secret, &mut rand::rng());
        let mut dec = Decoder::new(secret.len(), nrs.to_vec()).expect("unique share numbers");
        for &n in &nrs {
            dec.give_share(n, &enc.get_share(n).expect("known share number"))
                .expect("known share number");
        }
        dec
    }

    #[test]
    fn test_extract_to_buf_exact_size() {
        let secret = b"hello world";
        let dec = decoder_for(secret);
        let mut buf = vec![0xAAu8; secret.len()];
        dec.extract_to_buf(&mut buf)
            .expect("buffer is large enough");
        assert_eq!(buf, secret);
    }

    /// Regression: an oversized buffer used to panic (or mix in bytes from
    /// neighbouring shares) because the whole slice was iterated, not `size` bytes.
    #[test]
    fn test_extract_to_buf_oversized_buffer() {
        let secret = b"hello world";
        let dec = decoder_for(secret);
        let mut buf = vec![0xAAu8; secret.len() + 16];
        dec.extract_to_buf(&mut buf)
            .expect("buffer is large enough");
        assert_eq!(&buf[..secret.len()], secret);
        assert!(
            buf[secret.len()..].iter().all(|&b| b == 0xAA),
            "bytes past `size` must be left untouched"
        );
    }

    #[test]
    fn test_extract_to_buf_too_small() {
        let dec = decoder_for(b"hello world");
        let mut buf = [0xAAu8; 4];
        assert!(matches!(
            dec.extract_to_buf(&mut buf),
            Err(crate::Error::BufferTooSmall(11, 4))
        ));
        assert_eq!(buf, [0xAA; 4], "buffer must not be modified on error");
    }

    #[test]
    fn test_debug_does_not_leak_secret_material() {
        let secret = [0x11u8, 0x22, 0x33, 0x44];
        let nrs: Vec<_> = [1u8, 2, 3].into_iter().map(nz).collect();
        let mut enc = Encoder::new(secret.len(), nz(2), nrs.clone()).expect("valid encoder");
        enc.set_secret(&secret, &mut rand::rng());
        let enc_dbg = format!("{enc:?}");
        // A derived `Debug` would print the coefficients, which end with the secret.
        assert!(!enc_dbg.contains("17, 34, 51, 68"), "{enc_dbg}");
        assert!(!enc_dbg.contains("coeffs"), "{enc_dbg}");

        let mut dec = Decoder::new(secret.len(), nrs.clone()).expect("unique share numbers");
        dec.give_share(nz(1), &[0xAB, 0xCD, 0xEF, 0x01])
            .expect("known share number");
        let dec_dbg = format!("{dec:?}");
        assert!(!dec_dbg.contains("171, 205, 239, 1"), "{dec_dbg}");
        assert!(!dec_dbg.contains("shares"), "{dec_dbg}");
    }

    #[test]
    fn test_new_shares_resizes_and_clears() {
        let secret = b"hello world";
        let nrs: Vec<_> = [1u8, 7, 20, 200, 255].into_iter().map(nz).collect();
        let mut enc = Encoder::new(secret.len(), nz(3), nrs.clone()).expect("valid encoder");
        enc.set_secret(secret, &mut rand::rng());

        // Start with 4 slots, then switch to a different set of 3 numbers.
        let mut dec = Decoder::new(secret.len(), nrs[..4].to_vec()).expect("unique share numbers");
        dec.new_shares(vec![nrs[4], nrs[0], nrs[2]])
            .expect("unique share numbers");
        for &n in &[nrs[4], nrs[0], nrs[2]] {
            dec.give_share(n, &enc.get_share(n).expect("known share number"))
                .expect("known share number");
        }
        assert_eq!(&**dec.extract().expect("buffer sized"), secret);

        // Growing again must not carry over the old shares.
        dec.new_shares(nrs.clone()).expect("unique share numbers");
        assert!(dec.shares.iter().all(|&b| b == 0));
        assert_eq!(dec.shares.len(), nrs.len() * secret.len());
    }

    #[test]
    fn test_zero_length_secret() {
        let nrs: Vec<_> = [1u8, 2, 3].into_iter().map(nz).collect();
        let mut enc = Encoder::new(0, nz(2), nrs.clone()).expect("valid encoder");
        enc.set_secret(&[], &mut rand::rng());
        let share = enc.get_share(nz(1)).expect("known share number");
        assert!(share.is_empty());
        let mut dec = Decoder::new(0, nrs).expect("unique share numbers");
        dec.give_share(nz(1), &share).expect("known share number");
        assert!(dec.extract().expect("buffer sized").is_empty());
    }

    #[test]
    fn test_duplicate_share_numbers_rejected() {
        let dup: Vec<_> = [1u8, 7, 1].into_iter().map(nz).collect();
        assert!(matches!(
            Encoder::new(4, nz(2), dup.clone()),
            Err(crate::Error::DuplicateShareNumber)
        ));
        assert!(matches!(
            Decoder::new(4, dup.clone()),
            Err(crate::Error::DuplicateShareNumber)
        ));

        // A failed `new_shares` leaves the decoder as it was.
        let ok: Vec<_> = [1u8, 2, 3].into_iter().map(nz).collect();
        let mut dec = Decoder::new(4, ok.clone()).expect("unique share numbers");
        assert!(matches!(
            dec.new_shares(dup),
            Err(crate::Error::DuplicateShareNumber)
        ));
        assert_eq!(dec.sharenrs, ok);

        // The extremes of the range are not special.
        let edge: Vec<_> = [1u8, 255].into_iter().map(nz).collect();
        assert!(Encoder::new(4, nz(2), edge).is_ok());
        let edge_dup: Vec<_> = [255u8, 255].into_iter().map(nz).collect();
        assert!(Encoder::new(4, nz(2), edge_dup).is_err());
    }

    #[test]
    fn try_set_secret_propagates_rng_error() {
        let mut enc = Encoder::new(4, nz(2), vec![nz(1), nz(2)]).unwrap();
        assert!(enc.try_set_secret(b"abcd", &mut BadRng).is_err());
    }

    #[test]
    fn try_set_secret_failure_leaves_no_secret_behind() {
        let mut enc = Encoder::new(4, nz(2), vec![nz(1), nz(2)]).unwrap();
        enc.set_secret(b"abcd", &mut rand::rng());
        assert!(enc.try_set_secret(b"wxyz", &mut BadRng).is_err());
        assert_eq!(enc.coeffs.len(), 2 * 4);
        assert!(enc.coeffs.iter().all(|&b| b == 0));
    }

    #[test]
    fn encoder_recovers_after_failed_try_set_secret() {
        let mut enc = Encoder::new(4, nz(2), vec![nz(1), nz(2)]).unwrap();
        enc.set_secret(b"abcd", &mut rand::rng());
        assert!(enc.try_set_secret(b"wxyz", &mut BadRng).is_err());

        // Same size as before the failure, so the buffer must still be sized.
        enc.set_secret(b"wxyz", &mut rand::rng());
        let mut dec = Decoder::new(4, vec![nz(1), nz(2)]).unwrap();
        for n in [1, 2] {
            dec.give_share(nz(n), &enc.get_share(nz(n)).unwrap())
                .unwrap();
        }
        assert_eq!(&dec.extract().unwrap()[..], b"wxyz");
    }

    #[test]
    fn try_set_secret_succeeds_with_sys_rng() {
        let secret = [0xA5u8; 32];
        let mut enc = Encoder::new(secret.len(), nz(2), vec![nz(1), nz(2)]).unwrap();
        enc.try_set_secret(&secret, &mut rand::rngs::SysRng)
            .expect("SysRng");
        assert!(enc.coeffs[..secret.len()].iter().any(|&b| b != 0));

        let mut dec = Decoder::new(secret.len(), vec![nz(1), nz(2)]).unwrap();
        for n in [1, 2] {
            dec.give_share(nz(n), &enc.get_share(nz(n)).unwrap())
                .unwrap();
        }
        assert_eq!(&dec.extract().unwrap()[..], &secret);
    }

    #[test]
    fn try_set_secret_writes_random_bytes() {
        let secret = [0xA5u8; 32];
        let mut enc = Encoder::new(secret.len(), nz(2), vec![nz(1), nz(2)]).unwrap();
        enc.try_set_secret(&secret, &mut FixedRng)
            .expect("FixedRng");
        assert!(enc.coeffs[..secret.len()].iter().all(|&b| b == 0xbe));

        let mut dec = Decoder::new(secret.len(), vec![nz(1), nz(2)]).unwrap();
        for n in [1, 2] {
            dec.give_share(nz(n), &enc.get_share(nz(n)).unwrap())
                .unwrap();
        }
        assert_eq!(&dec.extract().unwrap()[..], &secret);
    }

    #[test]
    fn set_secret_writes_random_bytes() {
        let secret = [0xA5u8; 32];
        let mut enc = Encoder::new(secret.len(), nz(2), vec![nz(1), nz(2)]).unwrap();
        enc.set_secret(&secret, &mut FixedRng);
        assert!(enc.coeffs[..secret.len()].iter().all(|&b| b == 0xbe));

        let mut dec = Decoder::new(secret.len(), vec![nz(1), nz(2)]).unwrap();
        for n in [1, 2] {
            dec.give_share(nz(n), &enc.get_share(nz(n)).unwrap())
                .unwrap();
        }
        assert_eq!(&dec.extract().unwrap()[..], &secret);
    }
}
