//! Times the steps of a comparison on real libraries. Set `XRAY_BENCH_DIR` to a
//! directory holding `old/NAME` and `new/NAME` for each name below.

use std::hint::black_box;
use std::path::PathBuf;
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use xray::capability::{Capabilities, DEFAULT};
use xray::{diff, parse, reach};

const LIBRARIES: [&str; 2] = ["libcrypto.so.3", "libLLVM.so"];

fn benches(c: &mut Criterion) {
    let Some(dir) = std::env::var_os("XRAY_BENCH_DIR").map(PathBuf::from) else {
        eprintln!("XRAY_BENCH_DIR is not set: nothing to measure");
        return;
    };
    let table = Capabilities::parse(DEFAULT).expect("the built-in capability file parses");
    for name in LIBRARIES {
        let read = |side: &str| std::fs::read(dir.join(side).join(name)).expect(name);
        let (old, new) = (read("old"), read("new"));
        let before = parse::parse(&old).expect(name);
        let after = parse::parse(&new).expect(name);
        let report = diff::diff(&before, &after, &table);

        let mut group = c.benchmark_group(name);
        group
            .sample_size(10)
            .measurement_time(Duration::from_secs(10));
        group.bench_function("parse", |b| b.iter(|| parse::parse(black_box(&new))));
        group.bench_function("diff", |b| {
            b.iter(|| diff::diff(black_box(&before), black_box(&after), &table));
        });
        group.bench_function("trace", |b| {
            b.iter_batched(
                || diff::diff(&before, &after, &table),
                |mut found| diff::locate(&mut found, true, |t| parse::trace(black_box(&new), t)),
                criterion::BatchSize::PerIteration,
            );
        });
        let wanted = reach::candidates(&before, &after, &table);
        group.bench_function("reach", |b| {
            b.iter(|| {
                let was = parse::reach(black_box(&old), &wanted, None);
                parse::reach(black_box(&new), &wanted, was.as_ref().ok())
            });
        });
        group.finish();
        println!("{name}: {} findings", report.findings.len());
    }
}

criterion_group!(all, benches);
criterion_main!(all);
