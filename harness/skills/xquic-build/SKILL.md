---
name: xquic-build
description: Prepare and run XQUIC local compilation. Use when asked to compile, configure, or diagnose the local build environment for XQUIC, especially on macOS or Linux.
---

# XQUIC Build

1. Identify the host with `uname -s`. For hosts other than macOS and Linux,
   read [setup](../../../README.md) and [platform support](../../../docs/Platforms.md)
   before choosing the build command.
2. Identify the intended feature and TLS backend. Use
   `./scripts/validate.sh --list-features` to resolve an unclear feature key
   and the [configuration reference](../../development/validation.md#configuration)
   for non-default paths or toolchain inputs. Keep runtime fixtures enabled
   unless the requested output is compilation without runnable fixtures.
3. Run `./scripts/validate.sh build --dry-run` if the selected inputs need
   confirmation. Use the [build entry point](../../development/validation.md#build)
   for compilation. Inspect the first failing command before retrying. For
   missing tools or TLS dependencies, report what is missing and refer to
   repository setup before any installation or clone.
4. Report the platform, selected profile, build directory, TLS path and build
   mode, runtime fixture setting, exact command, and observed result. If the
   request requires regression evidence, continue with `test`.
