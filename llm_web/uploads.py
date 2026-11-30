import stat
import zlib
from hashlib import sha256
from io import BytesIO
from pathlib import Path, PurePosixPath
from zipfile import ZIP_DEFLATED, ZIP_STORED, BadZipFile, ZipFile

from .scanner import IGNORED_DIRECTORIES, ScanError

MAX_UPLOAD_BYTES = 10 * 1024 * 1024
MAX_SOURCE_BYTES = 1_000_000
MAX_PROJECT_BYTES = 20 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 1000


def _relative_path(name: str) -> PurePosixPath:
    path = PurePosixPath(name)
    if (
        not path.parts
        or path.is_absolute()
        or ".." in path.parts
        or any(char in "\\:" or ord(char) < 32 or ord(char) == 127 for char in name)
        or any(len(part.encode("utf-8")) > 255 for part in path.parts)
        or len(name.encode("utf-8")) > 1024
    ):
        raise ScanError("上传文件包含无效路径。")
    return path


def upload_filename(name: str) -> str:
    path = _relative_path(name)
    if path.name != name or path.suffix not in (".py", ".zip"):
        raise ScanError("请选择 .py 文件或 .zip 压缩包。")
    return name


def unpack_upload(root: Path, filename: str, payload: bytes) -> dict[str, str]:
    snapshot: dict[str, str] = {}

    def write(path: PurePosixPath, content: bytes) -> None:
        destination = root.joinpath(*path.parts)
        try:
            destination.parent.mkdir(parents=True, exist_ok=True)
            with destination.open("xb") as output:
                output.write(content)
        except (FileExistsError, NotADirectoryError) as error:
            raise ScanError("ZIP 包含重复或冲突的文件路径。") from error
        snapshot[path.as_posix()] = sha256(content).hexdigest()

    upload_filename(filename)
    if filename.endswith(".py"):
        if len(payload) > MAX_SOURCE_BYTES:
            raise ScanError("单个 Python 文件不能超过 1 MB。")
        write(PurePosixPath(filename), payload)
        return snapshot

    try:
        with ZipFile(BytesIO(payload)) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_ARCHIVE_ENTRIES:
                raise ScanError("ZIP 包不能超过 1000 个条目。")
            total = 0
            for entry in entries:
                path = _relative_path(entry.orig_filename)
                kind = stat.S_IFMT(entry.external_attr >> 16)
                if kind not in (0, stat.S_IFREG, stat.S_IFDIR):
                    raise ScanError("ZIP 包只能包含普通文件和目录。")
                if entry.is_dir() or kind == stat.S_IFDIR or path.suffix != ".py":
                    continue
                if IGNORED_DIRECTORIES.intersection(path.parts[:-1]) or "__MACOSX" in path.parts:
                    continue
                if entry.compress_type not in (ZIP_STORED, ZIP_DEFLATED) or entry.flag_bits & 1:
                    raise ScanError("ZIP 内的 Python 文件需使用 Store 或 Deflate，且不能加密。")
                if entry.file_size > MAX_SOURCE_BYTES:
                    raise ScanError("单个 Python 文件不能超过 1 MB。")
                if total + entry.file_size > MAX_PROJECT_BYTES:
                    raise ScanError("ZIP 内 Python 文件解压后合计不能超过 20 MiB。")
                with archive.open(entry) as source:
                    content = source.read(min(MAX_SOURCE_BYTES, MAX_PROJECT_BYTES - total) + 1)
                if len(content) != entry.file_size:
                    raise ScanError("ZIP 中的文件大小与记录不符。")
                total += len(content)
                write(path, content)
    except (BadZipFile, EOFError, NotImplementedError, UnicodeError, zlib.error) as error:
        raise ScanError("ZIP 文件损坏或格式无效。") from error

    if not snapshot:
        raise ScanError("ZIP 中没有可扫描的 Python 文件。")
    return snapshot
