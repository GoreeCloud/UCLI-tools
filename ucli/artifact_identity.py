"""Read the build order of a package from its own content or an exact name.

Android packages are ordered by the version code inside the file. Other files
need one build number or one X.Y.Z version in the name, with an optional
stage such as -dev.15. No signature check.
"""
import io
import re
import struct
import zipfile

MANIFEST_LIMIT = 4 * 1024 * 1024
BUILD = re.compile(r"(?<![A-Za-z0-9])build[-_.]?([0-9]{1,9})(?![A-Za-z0-9])", re.IGNORECASE)
VERSION = re.compile(r"(?<![A-Za-z0-9.])v?([0-9]{1,5})\.([0-9]{1,5})\.([0-9]{1,5})(?![0-9]|\.[0-9])")
# Stages from first to last. A version without a stage comes after all of them.
STAGES = ("dev", "alpha", "beta", "rc")
STAGE = re.compile(r"-(dev|alpha|beta|rc)\.(0|[1-9][0-9]{0,5})(?![0-9A-Za-z_]|\.[0-9])", re.IGNORECASE)
SIDECAR = (".sha256", ".sha512", ".sig", ".asc", ".json", ".md", ".txt")
PRERELEASE = re.compile(r"(?<![A-Za-z])(?:dev|alpha|beta|rc|pre|preview|nightly|snapshot|canary)(?![A-Za-z])", re.IGNORECASE)
VERSION_CODE, VERSION_CODE_MAJOR = 0x0101021B, 0x01010576


def _strings(chunk):
    count, _, flags, start = struct.unpack_from("<4I", chunk, 8)
    if count > 100000 or start > len(chunk):
        raise ValueError("invalid package manifest")
    result = []
    for (offset,) in struct.iter_unpack("<I", chunk[28:28 + 4 * count]):
        at = start + offset
        if flags & 0x100:
            at += 2 if chunk[at] & 0x80 else 1
            size = chunk[at]
            at += 1
            if size & 0x80:
                size = (size & 0x7F) << 8 | chunk[at]
                at += 1
            result.append(chunk[at:at + size].decode("utf-8", errors="replace"))
        else:
            size = struct.unpack_from("<H", chunk, at)[0]
            at += 2
            if size & 0x8000:
                size = (size & 0x7FFF) << 16 | struct.unpack_from("<H", chunk, at)[0]
                at += 2
            result.append(chunk[at:at + 2 * size].decode("utf-16-le", errors="replace"))
    return result


def _manifest(data):
    kind, header, total = struct.unpack_from("<HHI", data)
    if kind != 3 or header != 8 or total > len(data):
        raise ValueError("invalid package manifest")
    names, resources, at = None, (), 8
    while at + 8 <= total:
        kind, header, size = struct.unpack_from("<HHI", data, at)
        if size < 8 or header > size or at + size > total:
            raise ValueError("invalid package manifest")
        chunk = data[at:at + size]
        if kind == 1:
            names = _strings(chunk)
        elif kind == 0x180:
            resources = tuple(x for (x,) in struct.iter_unpack("<I", chunk[8:8 + (size - 8) // 4 * 4]))
        elif kind == 0x102:
            element, first, width, count = struct.unpack_from("<4xIHHH", chunk, header)
            if names is None or names[element] != "manifest" or width != 20 or count > 1000:
                raise ValueError("invalid package manifest")
            package, codes = None, {}
            for number in range(count):
                _, name, raw, _, _, form, value = struct.unpack_from("<3IHBBI", chunk, header + first + 20 * number)
                resource = resources[name] if name < len(resources) else 0
                if resource in (VERSION_CODE, VERSION_CODE_MAJOR):
                    if form not in (0x10, 0x11) or resource in codes:
                        raise ValueError("invalid package version code")
                    codes[resource] = value
                elif names[name] == "package" and raw < len(names):
                    package = names[raw]
            code = codes.get(VERSION_CODE_MAJOR, 0) << 32 | codes.get(VERSION_CODE, 0)
            if not code or not package or not re.fullmatch(r"[A-Za-z0-9_.]{3,255}", package):
                raise ValueError("package has no usable identity")
            return package, code
        at += size
    raise ValueError("invalid package manifest")


def android(data):
    """Return (application ID, version code) from an APK."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            found = [i for i in archive.infolist() if i.filename == "AndroidManifest.xml"]
            if len(found) != 1 or found[0].file_size > MANIFEST_LIMIT or found[0].flag_bits & 1:
                raise ValueError("invalid package manifest")
            with archive.open(found[0]) as stream:
                manifest = stream.read(MANIFEST_LIMIT + 1)
        if len(manifest) > MANIFEST_LIMIT:
            raise ValueError("invalid package manifest")
        return _manifest(manifest)
    except (zipfile.BadZipFile, struct.error, IndexError, NotImplementedError, RuntimeError, EOFError, OSError) as error:
        raise ValueError("unreadable Android package") from error


def identify(name, data):
    """Return (scheme, product identity, order). Different schemes must not be mixed."""
    numbers = BUILD.findall(name)
    if len(numbers) > 1:
        raise ValueError("more than one build number in a file name")
    if name.lower().endswith(".apk"):
        package, code = android(data)
        if numbers and int(numbers[0]) != code:
            raise ValueError("build number in the file name differs from the package")
        return "android-version-code", package, code
    if numbers:
        return "build-number", None, int(numbers[0])
    return "version", None, _version(name)[1]


def _version(name):
    """Return the version written in a file name and a number that sorts it."""
    versions = list(VERSION.finditer(name))
    if len(versions) != 1 or name.lower().endswith(SIDECAR):
        raise ValueError("no clear build number or version in a file name")
    text, end, stage, step = ".".join(versions[0].groups()), versions[0].end(), len(STAGES), 0
    found = STAGE.match(name, end)
    if found:
        stage, step, end = STAGES.index(found[1].lower()), int(found[2]), found.end()
        text += f"-{STAGES[stage]}.{step}"
    if PRERELEASE.search(name[:versions[0].start()] + " " + name[end:]):
        raise ValueError("unclear pre-release version in a file name")
    order = 0
    for part in (*map(int, versions[0].groups()), stage, step):
        order = order * 10 ** 6 + part
    return text, order + 1


def label(name, order):
    """Describe the order for a person: a build number, or the version in the name."""
    if name.lower().endswith(".apk") or BUILD.search(name):
        return {"build": order}
    return {"version": _version(name)[0]}
