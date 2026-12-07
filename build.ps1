# Build helper for this Windows dev box.
# Sets the MinGW linker on PATH and forces Rust's bundled self-contained MinGW CRT
# (target.rustflags in .cargo/config.toml does NOT apply to proc-macros/build scripts,
# so RUSTFLAGS must be set in the environment here).
#
# Usage:  .\build.ps1            # debug build
#         .\build.ps1 release    # release build
#         .\build.ps1 test       # run tests
param([string]$Mode = "debug")

$ErrorActionPreference = "Stop"
$mingw = "C:\Users\Administrator\opt\mingw64\bin"
if (Test-Path $mingw) { $env:Path = "$mingw;" + $env:Path }
$env:Path = "$env:USERPROFILE\.cargo\bin;" + $env:Path
$env:RUSTFLAGS = "-C link-self-contained=yes"

$manifest = Join-Path $PSScriptRoot "Cargo.toml"
switch ($Mode) {
    "release" { cargo build --release --manifest-path $manifest }
    "test"    { cargo test --manifest-path $manifest }
    default   { cargo build --manifest-path $manifest }
}
