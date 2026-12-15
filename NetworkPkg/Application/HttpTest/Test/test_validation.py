## @file
# Native tests of the exact assertion code linked into HttpTest.efi.
#
# Copyright (c) Microsoft Corporation.
# SPDX-License-Identifier: BSD-2-Clause-Patent
##

import ctypes
import pathlib
import subprocess
import tempfile
import unittest


class Header(ctypes.Structure):
    _fields_ = [("name", ctypes.c_char_p), ("value", ctypes.c_char_p)]


def utf16(text):
    encoded = text.encode("utf-16-le") + b"\0\0"
    return (ctypes.c_uint16 * (len(encoded) // 2)).from_buffer_copy(encoded)


class ValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = pathlib.Path(__file__).resolve().parents[1]
        root = source.parents[2]
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        library = pathlib.Path(cls.temp.name) / "validation.so"
        subprocess.run(
            [
                "gcc", "-shared", "-fPIC", "-fshort-wchar", "-Wall", "-Wextra",
                "-Werror", "-I", str(root / "MdePkg/Include"),
                "-I", str(root / "MdePkg/Include/X64"),
                str(source / "Validation.c"), "-o", str(library),
            ],
            check=True,
        )
        cls.lib = ctypes.CDLL(str(library))
        cls.lib.HttpTestParseSize.argtypes = [
            ctypes.POINTER(ctypes.c_uint16), ctypes.POINTER(ctypes.c_uint64)
        ]
        cls.lib.HttpTestParseDigest.argtypes = [
            ctypes.POINTER(ctypes.c_uint16), ctypes.POINTER(ctypes.c_uint8)
        ]
        cls.lib.HttpTestCheckHeaders.argtypes = [
            ctypes.POINTER(Header), ctypes.c_size_t, ctypes.c_uint64
        ]
        cls.lib.HttpTestCheckBody.argtypes = [
            ctypes.c_uint64, ctypes.c_uint64, ctypes.c_size_t,
            ctypes.c_size_t, ctypes.c_uint8
        ]
        for name in (
            "HttpTestParseSize", "HttpTestParseDigest",
            "HttpTestCheckHeaders", "HttpTestCheckBody"
        ):
            getattr(cls.lib, name).restype = ctypes.c_size_t

    def test_sizes_and_overflow(self):
        for text, expected in (("0", 0), ("12345", 12345),
                               (str(2**64 - 1), 2**64 - 1)):
            result = ctypes.c_uint64()
            self.assertEqual(self.lib.HttpTestParseSize(utf16(text), ctypes.byref(result)), 0)
            self.assertEqual(result.value, expected)
        for text in ("", "-1", "+1", " 1", "1 ", "0x10", str(2**64), "1x"):
            with self.subTest(text=text):
                result = ctypes.c_uint64()
                self.assertNotEqual(
                    self.lib.HttpTestParseSize(utf16(text), ctypes.byref(result)), 0
                )

    def test_digest_requires_exact_hex(self):
        digest = (ctypes.c_uint8 * 32)()
        text = "0123456789aBcDeF" * 4
        self.assertEqual(self.lib.HttpTestParseDigest(utf16(text), digest), 0)
        self.assertEqual(bytes(digest), bytes.fromhex(text))
        for invalid in ("", text[:-1], text + "0", "z" + text[1:]):
            self.assertNotEqual(self.lib.HttpTestParseDigest(utf16(invalid), digest), 0)

    def test_headers_are_independent_strict_framing_assertions(self):
        def check(pairs, size=8192):
            headers = (Header * len(pairs))(*(Header(*pair) for pair in pairs))
            return self.lib.HttpTestCheckHeaders(headers, len(headers), size)

        self.assertEqual(check([(b"cOnTeNt-LeNgTh", b" \t8192\t ")]), 0)
        self.assertEqual(check([(b"Content-Length", b"0")], 0), 0)
        self.assertEqual(
            check([(b"Content-Length", str(2**64 - 1).encode())], 2**64 - 1), 0
        )
        for pairs in (
            [],
            [(b"Content-Length", b"8191")],
            [(b"Content-Length", b"")],
            [(b"Content-Length", b"-1")],
            [(b"Content-Length", b"8192, 8192")],
            [(b"Content-Length", b"8192x")],
            [(b"Content-Length", str(2**64).encode())],
            [(b"Content-Length", b"8192"), (b"Content-Length", b"8192")],
            [(b"Transfer-Encoding", b"chunked"), (b"Content-Length", b"8192")],
            [(None, b"8192")],
            [(b"Content-Length", None)],
        ):
            with self.subTest(pairs=pairs):
                self.assertNotEqual(check(pairs), 0)

    def test_body_progress_and_exact_bounds(self):
        check = self.lib.HttpTestCheckBody
        self.assertEqual(check(8192, 0, 0, 4096, True), 0)  # headers-only completion
        self.assertEqual(check(8192, 4096, 4096, 4096, False), 0)
        self.assertEqual(check(0, 0, 0, 4096, True), 0)
        self.assertNotEqual(check(8192, 4096, 0, 4096, False), 0)
        self.assertNotEqual(check(8192, 4096, 4097, 8192, False), 0)
        self.assertNotEqual(check(8192, 0, 4097, 4096, True), 0)
        self.assertNotEqual(check(8192, 8193, 0, 4096, False), 0)


if __name__ == "__main__":
    unittest.main()
