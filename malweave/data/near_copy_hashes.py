"""Native TLSH and ssdeep bindings for the E1.2 pilot."""

import ctypes
from pathlib import Path

from malweave.data.storage_io import DataError, digest


class SimilarityHashes:
    def __init__(self, libfuzzy: Path):
        try:
            import tlsh
        except ImportError as error:
            raise DataError("Install the locked similarity dependency group.") from error

        self._tlsh = tlsh
        library = libfuzzy.resolve(strict=True)
        self._fuzzy = ctypes.CDLL(str(library))
        self._fuzzy.fuzzy_hash_buf.argtypes = [ctypes.c_char_p, ctypes.c_uint32, ctypes.c_char_p]
        self._fuzzy.fuzzy_hash_buf.restype = ctypes.c_int
        self._fuzzy.fuzzy_compare.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        self._fuzzy.fuzzy_compare.restype = ctypes.c_int
        self.identity = {"tlsh_version": tlsh.__version__, "libfuzzy_sha256": digest(library)}

    def tlsh_hash(self, payload: bytes) -> str | None:
        result = self._tlsh.hash(payload)
        return result if result not in ("", "TNULL") else None

    def tlsh_diff(self, left: str, right: str) -> int:
        return self._tlsh.diff(left, right)

    def ssdeep_hash(self, payload: bytes) -> str:
        # FUZZY_MAX_RESULT in ssdeep 2.14.1 fuzzy.h.
        output = ctypes.create_string_buffer(148)
        if len(payload) >= 2**32 or self._fuzzy.fuzzy_hash_buf(payload, len(payload), output):
            raise DataError("ssdeep could not hash an executable section.")
        return output.value.decode("ascii")

    def ssdeep_compare(self, left: str, right: str) -> int:
        score = self._fuzzy.fuzzy_compare(left.encode("ascii"), right.encode("ascii"))
        if score < 0:
            raise DataError("ssdeep could not compare section digests.")
        return score
