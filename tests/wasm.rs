//! End-to-end tests of both Wasmer backends using stock Valgrind on Linux x86-64.

use std::{fs, path::Path};

mod common;
use common::{cargo_checkct, edit_driver, fixture, init};

fn check(lib: &Path, success: bool, expected: &[&str]) {
    let output = cargo_checkct()
        .args([
            "checkct",
            "wasm",
            "--backend",
            "cranelift,singlepass",
            "--iterations",
            "2",
            "--dir",
        ])
        .arg(lib)
        .output()
        .unwrap();
    let report = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.status.success(), success, "{report}");
    for needle in expected {
        assert!(report.contains(needle), "missing {needle:?} in {report}");
    }
}

#[test]
#[ignore = "requires wasmcop, wasmcop-runner, and Valgrind on Linux x86-64"]
fn wasm_entrypoints() {
    let (_tmp, lib) = fixture("vulnerable_eq");
    init(
        &lib,
        r#"let table = core::hint::black_box([0u8, 1]);
    let index = (PublicRng.next_u64() >> 63) as usize;
    let byte = unsafe { table.as_ptr().add(index).read_volatile() };
    core::hint::black_box(byte ^ PrivateRng.next_u64() as u8);"#,
    );
    check(
        &lib,
        true,
        &["Wasmer cranelift", "Wasmer singlepass", "no findings"],
    );

    edit_driver(&lib, "driver", |driver| {
        driver
            + r#"
mod secret_branch {
    use super::*;

    #[checkct]
    pub fn high_bit() {
        let mut byte = 0u8;
        if PrivateRng.next_u64() >> 63 != 0 {
            unsafe { core::ptr::write_volatile(&mut byte, 1) };
        }
        core::hint::black_box(byte);
    }
}

mod secret_address {
    use super::*;

    #[checkct]
    pub fn high_bit() {
        let table = core::hint::black_box([0u8, 1]);
        let index = (PrivateRng.next_u64() >> 63) as usize;
        core::hint::black_box(unsafe { table.as_ptr().add(index).read_volatile() });
    }
}
"#
    });
    check(
        &lib,
        false,
        &[
            "secret_branch..high_bit",
            "BRANCH in ",
            "secret_address..high_bit",
            "MEMORY-ADDRESS in ",
        ],
    );

    edit_driver(&lib, "driver", |_| {
        "use checkct_macros::checkct;\n#[checkct]\npub fn trap() { panic!(\"expected trap\"); }\n"
            .into()
    });
    check(&lib, false, &["trap", "trapped"]);

    edit_driver(&lib, "driver", |_| "pub fn unmarked() {}\n".into());
    check(&lib, false, &["no Wasm #[checkct] entrypoints"]);

    // Old workspaces read each "secret" from a fixed address intercepted by BINSEC.
    // That address is ordinary linear memory on Wasm.
    fs::write(
        lib.join("checkct/driver/src/rng.rs"),
        r#"pub fn private_byte() -> u8 {
    unsafe { core::ptr::read_volatile(0xcafe as *const u8) }
}
"#,
    )
    .unwrap();
    edit_driver(&lib, "driver", |_| {
        r#"#[checkct_macros::checkct]
pub fn legacy_rng() { core::hint::black_box(crate::rng::private_byte()); }
"#
        .into()
    });
    check(&lib, false, &["missing Wasm RNG"]);
}
