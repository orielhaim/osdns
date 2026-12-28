#!/usr/bin/env python3
"""Measure a downstream release build without executing the resulting program."""
import argparse
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import tempfile
import time

SOURCE = """fn main() -> osdns::Result<()> {
    let manager = osdns::DnsManager::builder().owner("org.example.measure").build()?;
    println!("{:?}", manager.capabilities()?);
    // Keep the mutation and release paths reachable by the linker.
    if std::hint::black_box(false) {
        let config = osdns::DnsConfig::builder(osdns::DnsScope::Global)
            .nameserver("127.0.0.1".parse().unwrap()).build()?;
        manager.apply(&config)?.restore()?;
    }
    Ok(())
}
"""


def measure(source, features, jobs):
    with tempfile.TemporaryDirectory(prefix="osdns-measure-") as work:
        root = Path(work)
        env = dict(os.environ, CARGO_TARGET_DIR=str(root / "target"), CARGO_INCREMENTAL="0")
        manifest = f'path = {json.dumps(str(source))}'
        if features is not None:
            manifest += f', default-features = false, features = {json.dumps(features)}'
        (root / "Cargo.toml").write_text(f'''[package]
name = "osdns-measure"
version = "0.0.0"
edition = "2024"
[dependencies]
osdns = {{ {manifest} }}
[profile.release]
strip = true
''')
        (root / "Cargo.lock").write_bytes((source / "Cargo.lock").read_bytes())
        (root / "src").mkdir()
        (root / "src/main.rs").write_text(SOURCE)
        packages = subprocess.check_output(
            ["cargo", "tree", "--offline", "--edges", "normal,build", "--prefix", "none",
             "--no-dedupe", "--format", "{p}"],
            cwd=root, env=env, text=True,
        )
        active = {p for p in packages.splitlines() if not p.startswith(("osdns v", "osdns-measure v"))}
        start = time.monotonic()
        subprocess.run(
            ["cargo", "build", "--quiet", "--release", "--frozen", "-j", str(jobs)],
            cwd=root, env=env, check=True,
        )
        elapsed = time.monotonic() - start
        return len(active), (root / "target/release/osdns-measure").stat().st_size, elapsed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, help="Optional previous osdns source and lockfile")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--jobs", type=int, default=8)
    args = parser.parse_args()
    source = Path(__file__).resolve().parent.parent
    profiles = {"default": (source, None)}
    if args.reference:
        profiles = {"prototype": (args.reference.resolve(), None), **profiles}
    for feature in ["systemd-resolved", "network-manager", "debian-resolvconf", "openresolv", "resolv-conf"]:
        profiles[feature] = (source, [feature])
    profiles["file-backends"] = (source, ["resolv-conf", "debian-resolvconf", "openresolv"])
    results = {name: [] for name in profiles}
    for iteration in range(args.rounds):
        order = list(profiles)
        if iteration % 2:
            order.reverse()
        for name in order:
            count, size, elapsed = measure(*profiles[name], args.jobs)
            results[name].append(elapsed)
            print(f"{name} dependencies={count} bytes={size} seconds={elapsed:.2f} "
                  f"median={median(results[name]):.2f}", flush=True)


if __name__ == "__main__":
    main()
