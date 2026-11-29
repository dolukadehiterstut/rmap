# Arch Linux AUR packaging

The package is named **`rmap-bin`**: it installs the official prebuilt Linux
binary, not a source build. It installs `/usr/bin/rmap`, is MIT licensed and
supports `x86_64` Linux (the architecture for which an official release binary
is produced).

## Status

The packaging files live in `packaging/aur/`. The AUR package has **not** been submitted
or published from this repository; do not assume it exists on aur.archlinux.org.
After a GitHub Release is published, copy the SHA256 digest
from `rmap-<version>-x86_64-unknown-linux-gnu.tar.gz.sha256` into the PKGBUILD
and regenerate `.SRCINFO`.

## Install (once submitted)

```bash
git clone https://aur.archlinux.org/rmap-bin.git
cd rmap-bin
makepkg -si
```

## Maintainer validation

```bash
cd packaging/aur
makepkg --printsrcinfo > .SRCINFO   # regenerate after every version/checksum change
makepkg -si                         # clean Arch system or container
```

`makepkg` verifies the official GitHub release archive against the recorded
SHA256 before installing `rmap` with mode 755. A checksum mismatch is a hard
failure; never replace it with `SKIP` for a published package.
