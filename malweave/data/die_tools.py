"""Install and select the checksum-pinned Detect It Easy CLI and rules."""

from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory

from malweave.data.storage_io import DataError, digest, job_lock, json_write

DIE_VERSION = "4.0.0"
DIE_TIMEOUT_PER_MODE_SECONDS = 120
FILE_TIMEOUT_SECONDS = 10

RELEASE_URL = f"https://github.com/horsicq/DIE-engine/releases/download/{DIE_VERSION}"
CLI_PACKAGE = f"die_{DIE_VERSION}_jammy_amd64.deb"
CLI_SHA256 = "f125701cef35d747b9303daf8119e46ece85d1a0c66cf5ee5d302ad00e948729"
RUNTIME_PACKAGE = f"Detect_It_Easy-{DIE_VERSION}-x86_64.AppImage"
RUNTIME_SHA256 = "0191d4c5564dc6602130b9642e695abc0055c471a699d85b7bf03d3a63515a17"
PORTABLE_ROOT = Path("data/external/tools") / f"die-{DIE_VERSION}"
PORTABLE_BINARY = PORTABLE_ROOT / "bin/diec"
PORTABLE_LIBRARIES = PORTABLE_ROOT / "lib"

# The official .deb supplies diec and its rules. The release's AppImage supplies
# the Qt5/ICU runtime for Ubuntu 22.04 or newer without a system install.
RUNTIME_LIBRARIES = (
    "libQt5Script.so.5",
    "libQt5Core.so.5",
    "libdouble-conversion.so.3",
    "libicui18n.so.70",
    "libicuuc.so.70",
    "libicudata.so.70",
    "libpcre2-16.so.0",
    "libzstd.so.1",
    "libglib-2.0.so.0",
    "libpcre.so.3",
)


def require_die_version(version: str) -> None:
    if not re.search(rf"(?<![0-9.]){re.escape(DIE_VERSION)}(?![0-9.])", version):
        raise DataError(
            f"Packing audits use DiE {DIE_VERSION}. Run malweave data die-setup "
            f"or supply the matching diec binary. Found {version!r}."
        )


def _fetch(url: str, target: Path, checksum: str) -> None:
    if target.exists():
        if digest(target) != checksum:
            raise DataError(f"Download checksum mismatch: {target}; existing file preserved.")
        return
    partial = target.with_suffix(target.suffix + ".part")
    _run(
        [
            "curl",
            "--fail",
            "--location",
            "--retry",
            "3",
            "--continue-at",
            "-",
            "--output",
            str(partial),
            url,
        ]
    )
    if digest(partial) != checksum:
        raise DataError(f"Download checksum mismatch: {partial}")
    partial.replace(target)


def _run(command: list[str], **kwargs) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(command, check=True, **kwargs)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise DataError(
            f"DiE setup command failed: {command[0]}. Check system prerequisites."
        ) from error


def _install_bundle(tools: Path, destination: Path) -> None:
    cli, runtime = tools / CLI_PACKAGE, tools / RUNTIME_PACKAGE
    _fetch(f"{RELEASE_URL}/{CLI_PACKAGE}", cli, CLI_SHA256)
    _fetch(f"{RELEASE_URL}/{RUNTIME_PACKAGE}", runtime, RUNTIME_SHA256)
    runtime.chmod(0o700)
    with TemporaryDirectory(prefix=".die-install-", dir=tools) as work:
        directory = Path(work)
        unpacked = directory / "package"
        _run(["dpkg-deb", "-x", str(cli), str(unpacked)])
        _run([str(runtime), "--appimage-extract"], cwd=work, stdout=subprocess.DEVNULL)
        bundle = directory / "bundle"
        (bundle / "bin").mkdir(parents=True)
        (bundle / "lib").mkdir()
        shutil.copy2(unpacked / "usr/bin/diec", bundle / "bin/diec")
        rules = unpacked / "usr/lib/die"
        for name in ("db", "db_custom"):
            shutil.copytree(rules / name, bundle / name)
        libraries = directory / "squashfs-root/usr/lib"
        for name in RUNTIME_LIBRARIES:
            shutil.copyfile(libraries / name, bundle / "lib" / name)
        version = _bundle_version(bundle)
        json_write(
            bundle / "installation.json",
            {
                "version": DIE_VERSION,
                "cli_sha256": CLI_SHA256,
                "runtime_sha256": RUNTIME_SHA256,
                "rules_sha256": rule_digest(bundle / "db"),
                "binary_sha256": digest(bundle / "bin/diec"),
            },
        )
        require_die_version(version)
        bundle.replace(destination)


def _bundle_version(bundle: Path) -> str:
    environment = os.environ.copy()
    library_path = [str(bundle / "lib"), environment.get("LD_LIBRARY_PATH")]
    environment["LD_LIBRARY_PATH"] = os.pathsep.join(part for part in library_path if part)
    return _run(
        [str(bundle / "bin/diec"), "--version"],
        env=environment,
        capture_output=True,
        text=True,
        timeout=15,
    ).stdout.strip()


def setup_die(root: Path) -> dict[str, str]:
    """Stage the official Linux CLI, runtime and signature databases in the workspace."""
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise DataError("The pinned DiE setup requires Linux x86_64.")
    for command in ("curl", "file", "dpkg-deb"):
        if not shutil.which(command):
            raise DataError(f"Install system prerequisite: {command}")
    root = root.resolve()
    destination = root / PORTABLE_ROOT
    with job_lock(destination.parent):
        if not destination.exists():
            _install_bundle(destination.parent, destination)
        try:
            receipt = json.loads((destination / "installation.json").read_bytes())
        except (OSError, ValueError) as error:
            raise DataError(
                f"DiE installation metadata is missing or invalid: {destination}"
            ) from error
        if receipt != {
            "version": DIE_VERSION,
            "cli_sha256": CLI_SHA256,
            "runtime_sha256": RUNTIME_SHA256,
            "rules_sha256": rule_digest(destination / "db"),
            "binary_sha256": digest(destination / "bin/diec"),
        }:
            raise DataError(f"The pinned DiE installation differs from its receipt: {destination}")
        version = _bundle_version(destination)
        require_die_version(version)
        env = destination / "env.sh"
        env.write_text(
            "# Source this file from Bash.\n"
            'MALWEAVE_DIE_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"\n'
            'export PATH="$MALWEAVE_DIE_ROOT/bin:$PATH"\n'
            'export LD_LIBRARY_PATH="$MALWEAVE_DIE_ROOT/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"\n'
        )
    return {"die": version, "environment": str(env)}


def die_database(command: str) -> Path:
    """Locate the signature directory beside a CLI binary or its installation prefix."""
    binary = Path(shutil.which(command) or command).resolve()
    candidates = (
        binary.parent / "db",
        binary.parent.parent / "db",
        binary.parent.parent / "lib/die/db",
    )
    return next((path for path in candidates if path.is_dir()), candidates[0])


def die_database_arguments(command: str) -> list[str]:
    database = die_database(command)
    if not database.is_dir():
        return []
    arguments = ["--database", str(database)]
    custom = database.parent / "db_custom"
    if custom.is_dir():
        arguments.extend(["--customdatabase", str(custom)])
    return arguments


def rule_digest(root: Path) -> str:
    result = sha256()
    for database in (root, root.parent / "db_custom"):
        for path in sorted(database.rglob("*")):
            if path.is_file():
                result.update(path.relative_to(root.parent).as_posix().encode())
                result.update(bytes.fromhex(digest(path)))
    return result.hexdigest()
