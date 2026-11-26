// Builds the vendored HAETAE-5 and QR-UOV 1q127L3 (SHAKE) C code.
// RISC-V (CKB-VM): freestanding, with the minimal headers in c/glue/libc.
// Native (CLI and tests): the host C library.
use std::env;

const HAETAE_SRCS: &[&str] = &[
    "decompose.c",
    "encoding.c",
    "fft.c",
    "fips202.c",
    "fixpoint.c",
    "ntt.c",
    "packing.c",
    "poly.c",
    "polyfix.c",
    "polymat.c",
    "polyvec.c",
    "reduce.c",
    "sampler.c",
    "sign.c",
    "symmetric-shake.c",
];

const QRUOV_SRCS: &[&str] = &[
    "linsys.c",
    "prg.c",
    "qrop.c",
    "qruov_common.c",
    "opt/qruov.c",
    "opt/emi_transform.c",
    "opt/emi_transform_gen.c",
];

fn base(riscv: bool) -> cc::Build {
    let mut b = cc::Build::new();
    b.opt_level(3)
        .warnings(true)
        .extra_warnings(true)
        .warnings_into_errors(true);
    if riscv {
        b.include("c/glue/libc")
            .flag("-ffreestanding")
            .flag("-fno-builtin-printf")
            .flag("-march=rv64imc_zba_zbb_zbc_zbs")
            .flag("-mabi=lp64");
    }
    b
}

fn main() {
    let target = env::var("TARGET").unwrap();
    let riscv = target.starts_with("riscv64");

    let mut h = base(riscv);
    h.include("c/haetae/include")
        .include("c/glue")
        .define("HAETAE_CONFIG_MODE", "HAETAE_MODE5");
    for f in HAETAE_SRCS {
        h.file(format!("c/haetae/src/{f}"));
    }
    h.file("c/glue/haetae_glue.c");
    h.compile("agility_haetae");

    let mut q = base(riscv);
    // c/glue comes first so its prim.h replaces the OpenSSL one.
    q.include("c/glue")
        .include("c/qruov/src")
        .include("c/qruov/src/opt")
        .define("QRUOV_PARAM_1q127L3", None)
        .define("PRG_IS_AES", "0")
        .file("c/glue/prim_shake.c")
        .file("c/glue/qruov_glue.c");
    for f in QRUOV_SRCS {
        q.file(format!("c/qruov/src/{f}"));
    }
    if riscv {
        q.file("c/glue/riscv_libc.c");
    }
    q.compile("agility_qruov");

    println!("cargo:rerun-if-changed=c");
}
