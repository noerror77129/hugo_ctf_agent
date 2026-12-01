"""Best-effort unprivileged namespace/chroot sandbox setup for the workbench."""
from __future__ import annotations

import subprocess

SETUP_SCRIPT = r"""
set -eu
trap 'exit 125' EXIT
ROOT="$1"; WORK="$2"; shift 2
mkdir -p "$ROOT"/usr "$ROOT"/etc "$ROOT"/tmp "$ROOT"/dev "$ROOT"/workspace

# bind_tree walks a source directory and mirrors it under the sandbox.
# Some kernels refuse to bind a directory whose subtree contains locked
# submounts owned by a parent namespace (WSL2 mounts its drivers at
# /usr/lib/wsl and its modules at /usr/lib/modules).  When that happens,
# fall back to binding the same-filesystem child directories individually;
# locked mountpoints and their contents are skipped, everything else is
# provided read-only.  mountpoint(1) from util-linux detects submounts.
# MODE=prepare only creates the target skeleton (mounts need mountpoint
# dirs, and the skeleton becomes read-only before any bind); MODE=bind
# performs the binds themselves.
MODE=prepare
MOUNTED=""
bind_tree() {
    local src="$1" dst="$2" depth="$3"
    local src_dev child child_dev failed
    case " $MOUNTED " in *" $src "*)
        if [ "$MODE" = bind ]; then return 0; fi
        ;;
    esac
    if [ "$src" != "/" ] && mountpoint -q "$src" 2>/dev/null; then
        return 0
    fi
    mkdir -p "$dst"
    if [ "$MODE" = bind ] && mount --bind "$src" "$dst" 2>/dev/null; then
        mount -o remount,ro,bind "$dst" 2>/dev/null || true
        MOUNTED="$MOUNTED $src "
        return 0
    fi
    [ "$depth" -gt 0 ] || return 1
    src_dev="$(stat -c %d "$src" 2>/dev/null || echo '?')"
    failed=0
    for child in "$src"/*; do
        [ -d "$child" ] || continue
        if mountpoint -q "$child" 2>/dev/null; then
            continue
        fi
        child_dev="$(stat -c %d "$child" 2>/dev/null || echo '?')"
        [ "$src_dev" = "$child_dev" ] || continue
        bind_tree "$child" "$dst/${child##*/}" "$((depth - 1))" || failed=1
    done
    return $failed
}

# usr-merged systems symlink /bin -> usr/bin etc.; mirror the same relative
# symlink inside the sandbox so both paths resolve once /usr is bound.
# Idempotent: the sandbox root persists across workbench calls.
for d in /bin /sbin /lib /lib64; do
    if [ -L "$d" ]; then
        if [ -L "$ROOT$d" ]; then
            :
        else
            rm -rf "$ROOT$d"
            ln -s "$(readlink "$d")" "$ROOT$d"
        fi
    elif [ -d "$d" ]; then
        bind_tree "$d" "$ROOT$d" 2 || true
    fi
done
[ -d /usr ] && { bind_tree /usr "$ROOT/usr" 2 || true; }
if [ -f /etc/ld.so.cache ]; then
    touch "$ROOT/etc/ld.so.cache"
fi
for f in /etc/localtime /etc/alternatives; do
    if [ -e "$f" ]; then
        if [ -d "$f" ]; then
            mkdir -p "$ROOT$f"
        else
            mkdir -p "$ROOT$(dirname "$f")"
            touch "$ROOT$f"
        fi
    fi
done
for d in null zero urandom random; do
    if [ -e "/dev/$d" ]; then
        touch "$ROOT/dev/$d"
    fi
done
# Optional short-path broker mount point (see the mount below): must exist
# before the skeleton is frozen read-only.
if [ -n "${CTFNET_SRC:-}" ] && [ -d "$CTFNET_SRC" ]; then
    mkdir -p "$ROOT/ctfnet"
fi
if [ -n "${CTFVENV_SRC:-}" ] && [ -d "$CTFVENV_SRC" ]; then
    mkdir -p "$ROOT/ctfvenv"
fi
if [ -n "${CTFNUCLEI_SRC:-}" ] && [ -d "$CTFNUCLEI_SRC" ]; then
    mkdir -p "$ROOT/ctftools/nuclei-templates"
fi
if [ -n "${CTFEXPLOITDB_SRC:-}" ] && [ -d "$CTFEXPLOITDB_SRC" ]; then
    mkdir -p "$ROOT/ctftools/exploitdb"
fi

# A bind mount does not carry submounts, so the skeleton must be frozen
# read-only BEFORE any content bind: doing it after would shadow every
# submount with the empty skeleton.  Later mounts stack on top of this
# read-only root and may be writable (/tmp, /workspace).
mount --bind "$ROOT" "$ROOT"
mount -o remount,ro,bind "$ROOT"

MODE=bind
for d in /bin /sbin /lib /lib64; do
    if [ -L "$d" ]; then
        :
    elif [ -d "$d" ]; then
        bind_tree "$d" "$ROOT$d" 2 || true
    fi
done
[ -d /usr ] && { bind_tree /usr "$ROOT/usr" 2 || true; }
if [ -f /etc/ld.so.cache ]; then
    mount --bind /etc/ld.so.cache "$ROOT/etc/ld.so.cache"
    mount -o remount,ro,bind "$ROOT/etc/ld.so.cache" 2>/dev/null || true
fi
for f in /etc/localtime /etc/alternatives; do
    if [ -e "$f" ]; then
        mount --bind "$f" "$ROOT$f"
        mount -o remount,ro,bind "$ROOT$f" 2>/dev/null || true
    fi
done
for d in null zero urandom random; do
    if [ -e "/dev/$d" ]; then
        mount --bind "/dev/$d" "$ROOT/dev/$d"
    fi
done
mount --bind "$WORK" "$ROOT/workspace"
if [ -n "${CTFHANDOUT_SRC:-}" ] && [ -d "$CTFHANDOUT_SRC" ]; then
    mkdir -p "$ROOT/workspace/handout"
    mount --bind "$CTFHANDOUT_SRC" "$ROOT/workspace/handout"
    mount -o remount,ro,bind "$ROOT/workspace/handout" 2>/dev/null || true
fi
mount -t tmpfs tmpfs "$ROOT/tmp"
# Optional short-path broker mount: unix socket paths are capped at 108
# bytes, so the workbench keeps its broker socket in a short host directory
# and this makes it visible at /ctfnet inside the sandbox.
if [ -n "${CTFNET_SRC:-}" ] && [ -d "$CTFNET_SRC" ]; then
    mkdir -p "$ROOT/ctfnet"
    mount --bind "$CTFNET_SRC" "$ROOT/ctfnet"
fi
if [ -n "${CTFVENV_SRC:-}" ] && [ -d "$CTFVENV_SRC" ]; then
    mkdir -p "$ROOT/ctfvenv"
    mount --bind "$CTFVENV_SRC" "$ROOT/ctfvenv"
    mount -o remount,ro,bind "$ROOT/ctfvenv" 2>/dev/null || true
fi
if [ -n "${CTFNUCLEI_SRC:-}" ] && [ -d "$CTFNUCLEI_SRC" ]; then
    mkdir -p "$ROOT/ctftools/nuclei-templates"
    mount --bind "$CTFNUCLEI_SRC" "$ROOT/ctftools/nuclei-templates"
    mount -o remount,ro,bind "$ROOT/ctftools/nuclei-templates" 2>/dev/null || true
fi
if [ -n "${CTFEXPLOITDB_SRC:-}" ] && [ -d "$CTFEXPLOITDB_SRC" ]; then
    mkdir -p "$ROOT/ctftools/exploitdb"
    mount --bind "$CTFEXPLOITDB_SRC" "$ROOT/ctftools/exploitdb"
    mount -o remount,ro,bind "$ROOT/ctftools/exploitdb" 2>/dev/null || true
fi
trap - EXIT
exec chroot "$ROOT" /bin/sh -c 'cd /workspace && exec "$@"' sh "$@"
"""


_SANDBOX_PROBE: bool | None = None


def _probe_sandbox(unshare: str | None) -> bool:
    global _SANDBOX_PROBE
    if _SANDBOX_PROBE is not None:
        return _SANDBOX_PROBE
    if not unshare:
        _SANDBOX_PROBE = False
        return False
    try:
        probe = subprocess.run(
            [
                unshare,
                "--user",
                "--map-root-user",
                "--mount",
                "--pid",
                "--net",
                "--fork",
                "--kill-child",
                "--",
                "/bin/true",
            ],
            capture_output=True,
            timeout=5,
            env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C.UTF-8"},
        )
        _SANDBOX_PROBE = probe.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        _SANDBOX_PROBE = False
    return _SANDBOX_PROBE
