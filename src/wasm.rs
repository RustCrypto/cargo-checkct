// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{fs, io::Write, num::NonZeroU32, path::Path, process::Command};

use anyhow::{Context, Result, bail, ensure};
use wasmparser::{BinaryReader, ExternalKind, Parser, Payload};

use crate::run::build_drivers;

const TARGET: &str = "wasm32-unknown-unknown";

/// Wasmcop's call syntax accepts dots in names but cannot spell Rust's `::`.
/// Change only the export names in a temporary copy. In particular the code,
/// function indices, byte offsets and DWARF of the Cargo artifact stay intact.
fn prepare_module(module: &mut [u8]) -> Result<Vec<String>> {
    let mut entries = Vec::new();
    let mut has_rng = false;
    let mut has_panic = false;
    for payload in Parser::new(0).parse_all(module) {
        let Payload::ExportSection(exports) = payload? else {
            continue;
        };
        for export in exports.into_iter_with_offsets() {
            let (offset, export) = export?;
            if export.kind != ExternalKind::Func {
                continue;
            }
            match export.name {
                "__checkct_wasm_private_rand_v1" => has_rng = true,
                "__checkct_wasm_panic_v1" => has_panic = true,
                name if name.starts_with("__checkct_wasm__") => {
                    let mut reader = BinaryReader::new(&module[offset as usize..], offset);
                    reader.read_var_u32()?; // Skip the length prefix before the name.
                    let start = reader.original_position() as usize;
                    let alias = call_name(name, entries.len());
                    entries.push((start, alias));
                }
                _ => (),
            }
        }
    }
    // Older native templates read from fixed addresses. In Wasm those can be
    // valid, public memory, so accepting an old RNG could give a false pass.
    ensure!(
        has_rng && has_panic,
        "missing Wasm RNG or panic hook; update the generated driver support files (see README)"
    );
    ensure!(
        !entries.is_empty(),
        "no Wasm #[checkct] entrypoints; check the target cfgs and update the vendored checkct_macros (see README)"
    );
    let mut calls = Vec::with_capacity(entries.len());
    for (start, alias) in entries {
        module[start..start + alias.len()].copy_from_slice(alias.as_bytes());
        calls.push(alias);
    }
    calls.sort_unstable();
    Ok(calls)
}

/// Return an equally long export name in Wasmcop's call grammar.
fn call_name(name: &str, index: usize) -> String {
    let alias = name.replace("::", "..");
    if alias
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.'))
    {
        return alias;
    }
    // Rust permits some Unicode identifier characters that Wasmcop rejects.
    // '$' cannot occur in a Rust identifier, so this namespace is available.
    let alias = format!("${index:0width$}", width = name.len() - 1);
    println!("{alias} = {name}");
    alias
}

pub fn run(dir: &Path, backends: &[String], iterations: NonZeroU32, seed: u64) -> Result<()> {
    let wasmcop =
        which::which("wasmcop").context("wasmcop is required for the Wasm backend (see README)")?;
    let mut findings = false;
    let mut incomplete = false;
    for binary in build_drivers(dir, Some(TARGET))? {
        let mut module =
            fs::read(&binary.path).with_context(|| format!("reading {:?}", binary.path))?;
        let entries =
            prepare_module(&mut module).with_context(|| format!("driver {}", binary.driver))?;
        let mut input = tempfile::Builder::new().suffix(".wasm").tempfile()?;
        input.write_all(&module)?;
        // One backend per invocation. Wasmcop can exit successfully if one
        // backend is skipped but another ran; every requested backend must run.
        for backend in backends {
            println!(
                "{}: {TARGET}, Wasmer {backend}, x86-64 AVX2, {iterations} iterations, seed {seed}",
                binary.driver
            );
            let mut command = Command::new(&wasmcop);
            command
                .arg("check")
                .arg(input.path())
                .args(["--backend", backend, "--cpu", "avx2"])
                .arg("--iterations")
                .arg(iterations.to_string())
                .arg("--seed")
                .arg(seed.to_string());
            for name in &entries {
                command.arg("--call").arg(format!("{name}()"));
            }
            match command.status().context("running wasmcop")?.code() {
                Some(0) => (),
                Some(1) => findings = true,
                _ => incomplete = true,
            }
        }
    }
    if incomplete {
        bail!("Wasm analysis incomplete; see the wasmcop reports above");
    }
    if findings {
        bail!("Wasm analysis found secret-dependent execution");
    }
    println!("No findings on the executed Wasm paths.");
    Ok(())
}
