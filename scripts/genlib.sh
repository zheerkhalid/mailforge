#!/bin/sh
# Regenerates src/lib.rs from the modules present in src/.
cd "$(dirname "$0")/.."
{
echo '//! MailForge: a private, local-first email client for Windows.'
echo '//!'
echo '//! The logic lives in this library so that it can be tested; `main.rs` only'
echo '//! parses the command line and opens the window.'
for f in src/*.rs; do n=$(basename $f .rs); [ "$n" = lib ] || [ "$n" = main ] || echo "pub mod $n;"; done
[ -f src/ui/mod.rs ] && echo "pub mod ui;"; true
} > src/lib.rs
