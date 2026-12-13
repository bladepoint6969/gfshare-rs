//! Compares `Encoder::get_share` (which builds a 256-entry multiply table per
//! call) against a per-byte log/exp implementation of the same computation.
#![allow(missing_docs, clippy::unwrap_used)]

use std::{hint::black_box, num::NonZeroU8};

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use gfshare_core::Encoder;
use rand::{Rng, SeedableRng, rngs::StdRng};

const SIZES: &[usize] = &[16, 32, 64, 128, 256, 512, 1024, 4096];
const THRESHOLD: u8 = 3;
const SHARE_NR: u8 = 7;

fn tables() -> ([u8; 256], [u8; 510]) {
    let mut logs = [0u8; 256];
    let mut exps = [0u8; 510];
    let mut x: u32 = 1;
    for i in 0..255 {
        logs[x as usize] = i as u8;
        exps[i] = x as u8;
        exps[i + 255] = x as u8;
        x <<= 1;
        if x >= 256 {
            x ^= 0x11d;
        }
    }
    (logs, exps)
}

/// Horner evaluation with a zero check and log/exp lookups for every byte.
fn log_exp_share(
    coeffs: &[u8],
    size: usize,
    nr: u8,
    logs: &[u8; 256],
    exps: &[u8; 510],
) -> Vec<u8> {
    let ilog = logs[nr as usize] as usize;
    let mut chunks = coeffs.chunks_exact(size);
    let mut share = chunks.next().unwrap().to_vec();
    for coeff in chunks {
        for (b, &c) in share.iter_mut().zip(coeff) {
            let m = if *b == 0 {
                0
            } else {
                exps[ilog + logs[*b as usize] as usize]
            };
            *b = m ^ c;
        }
    }
    share
}

fn bench(c: &mut Criterion) {
    let (logs, exps) = tables();
    let threshold = NonZeroU8::new(THRESHOLD).unwrap();
    let nr = NonZeroU8::new(SHARE_NR).unwrap();
    let sharenrs: Vec<_> = (1..=5u8).map(|n| NonZeroU8::new(n + 5).unwrap()).collect();
    assert!(sharenrs.contains(&nr));

    let mut group = c.benchmark_group("get_share");
    for &size in SIZES {
        let mut secret = vec![0u8; size];
        StdRng::seed_from_u64(1).fill_bytes(&mut secret);

        // `set_secret` fills the non-secret coefficients from the RNG, then
        // places the secret last. Rebuild the same layout for the baseline.
        let mut enc = Encoder::new(size, threshold, sharenrs.clone()).unwrap();
        enc.set_secret(&secret, &mut StdRng::seed_from_u64(2));
        let mut coeffs = vec![0u8; (THRESHOLD as usize - 1) * size];
        StdRng::seed_from_u64(2).fill_bytes(&mut coeffs);
        coeffs.extend_from_slice(&secret);

        assert_eq!(
            enc.get_share(nr).unwrap(),
            log_exp_share(&coeffs, size, SHARE_NR, &logs, &exps),
            "implementations disagree at size {size}"
        );

        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::new("encoder", size), &size, |b, _| {
            b.iter(|| black_box(enc.get_share(black_box(nr)).unwrap()));
        });
        group.bench_with_input(BenchmarkId::new("log_exp", size), &size, |b, _| {
            b.iter(|| {
                black_box(log_exp_share(
                    black_box(&coeffs),
                    size,
                    SHARE_NR,
                    &logs,
                    &exps,
                ))
            });
        });
    }
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
