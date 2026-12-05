#!/usr/bin/env python3
"""zipalign 的纯 Python 替代（原版是 x86_64 二进制，跑不了）。
规则同 zipalign：未压缩条目按 4 字节对齐，.so 按 4096 字节对齐；
用 extra field（ID 0xD935）填充，不改变内容。
"""
import struct
import sys
import zipfile
import zlib

EXTRA_ID = 0xD935


def rebuild(src, dst):
    zin = zipfile.ZipFile(src)
    items = [(i.filename, zin.read(i.filename), i.compress_type, i.date_time) for i in zin.infolist()]
    zin.close()

    out = bytearray()
    central = []

    for name, data, ctype, dtime in items:
        name_b = name.encode("utf-8")
        compress = (ctype == zipfile.ZIP_DEFLATED)
        if compress:
            co = zlib.compressobj(9, zlib.DEFLATED, -15)
            cdata = co.compress(data) + co.flush()
            method = 8
        else:
            cdata = data
            method = 0

        crc = zlib.crc32(data) & 0xFFFFFFFF
        align = 4096 if name.endswith(".so") else (4 if not compress else 0)

        base = len(out) + 30 + len(name_b)
        extra = b""
        if align and base % align:
            pad = align - (base % align)
            if pad < 4:
                pad += align
            extra = struct.pack("<HH", EXTRA_ID, pad - 4) + b"\x00" * (pad - 4)

        dos_time = ((dtime[3] << 11) | (dtime[4] << 5) | (dtime[5] // 2)) & 0xFFFF
        dos_date = (((dtime[0] - 1980) << 9) | (dtime[1] << 5) | dtime[2]) & 0xFFFF

        offset = len(out)
        out += struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, method,
                           dos_time, dos_date, crc, len(cdata), len(data),
                           len(name_b), len(extra))
        out += name_b + extra + cdata

        central.append((name_b, method, dos_time, dos_date, crc,
                        len(cdata), len(data), offset, extra))

    cd_start = len(out)
    for name_b, method, dos_time, dos_date, crc, csz, usz, off, extra in central:
        out += struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0, method,
                           dos_time, dos_date, crc, csz, usz, len(name_b),
                           len(extra), 0, 0, 0, 0, off)
        out += name_b + extra
    cd_size = len(out) - cd_start

    out += struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(central), len(central),
                       cd_size, cd_start, 0)

    with open(dst, "wb") as f:
        f.write(out)


if __name__ == "__main__":
    rebuild(sys.argv[1], sys.argv[2])
    print("aligned ->", sys.argv[2])
