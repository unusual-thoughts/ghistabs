"""Compares a rebuilt PE fixture with the committed one, past what a rebuild cannot reproduce.

Prints the verdict and exits 0 when the two are alike as far as it can tell:
  - "identical but for the PE timestamp and checksum": old ld stamps the link time into the COFF header;
  - "same .text": the code is byte for byte the committed code, the rest (a Rich header, a /Brepro hash,
    import hints from another SDK) is not.
Exits 1 with "differs" otherwise, and 2 when either file is not a PE.
"""
import struct
import sys


def headers(b):
    if b[:2] != b'MZ':
        return None
    pe = struct.unpack_from('<I', b, 0x3c)[0]
    if b[pe:pe + 4] != b'PE\0\0':
        return None
    return pe


def sections(b, pe):
    count, opt_size = struct.unpack_from('<H', b, pe + 6)[0], struct.unpack_from('<H', b, pe + 20)[0]
    table = pe + 24 + opt_size
    out = {}
    for i in range(count):
        e = table + 40 * i
        name = b[e:e + 8].rstrip(b'\0').decode('latin-1')
        size, ptr = struct.unpack_from('<II', b, e + 16)
        out.setdefault(name, b[ptr:ptr + size])
    return out


def main(built, committed):
    a, b = bytearray(open(built, 'rb').read()), bytearray(open(committed, 'rb').read())
    pa, pb = headers(a), headers(b)
    if pa is None or pb is None:
        print('not a PE')
        return 2
    na, nb = bytearray(a), bytearray(b)
    for n, p in ((na, pa), (nb, pb)):
        n[p + 8:p + 12] = bytes(4)    # COFF TimeDateStamp
        n[p + 88:p + 92] = bytes(4)   # optional header CheckSum
    if na == nb:
        print('identical but for the PE timestamp and checksum')
        return 0
    ta, tb = sections(a, pa).get('.text'), sections(b, pb).get('.text')
    if ta is not None and ta == tb:
        print('same .text')
        return 0
    print('differs')
    return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1], sys.argv[2]))
