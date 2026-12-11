#!/usr/bin/env python3
"""Endpoint probe for RFC 9001 Section 8.4 (case 900)."""
# Sends QUIC v1 Initial packets with a well-formed ClientHello whose
# legacy_session_id is non-empty (TLS middlebox compatibility mode, prohibited
# in QUIC) and expects the server to answer CONNECTION_CLOSE with
# PROTOCOL_VIOLATION (0x0a) in an Initial packet, which is the only packet
# type a client can decrypt before the handshake succeeds. The same
# ClientHello with an empty field is sent first and must get a ServerHello,
# which proves the server rejects the field and not a malformed message.
# Initial keys are derived from the public RFC 9001 Section 5.2 salt and the
# client-chosen DCID, so no production hook is needed.
#
# Requires the Python "cryptography" package.
#
# Prints "[legacy-session-id-test]|case:900|close_error:0xa|cc_pkt:initial|"
# on success and exits 0; any other outcome exits 1 with a diagnostic line.

import argparse
import hmac
import socket
import struct
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

INITIAL_SALT_V1 = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
DCID = bytes.fromhex("8394c8f03e515708")
DCID_CONTROL = bytes.fromhex("8394c8f03e515709")
SCID = bytes.fromhex("fbbf5c1b3d2a4e69")
MARKER = "[legacy-session-id-test]|case:900|"
PKT_INITIAL = 0
PKT_HANDSHAKE = 2
FRAME_CRYPTO = 0x06
FRAME_CONNECTION_CLOSE = 0x1c


def hkdf_expand_label(secret, label, length):
    full_label = b"tls13 " + label
    info = (struct.pack("!H", length) + bytes([len(full_label)])
            + full_label + b"\x00")
    return HKDFExpand(algorithm=hashes.SHA256(), length=length,
                      info=info).derive(secret)


def initial_keys(dcid, role):
    initial_secret = hmac.new(INITIAL_SALT_V1, dcid, "sha256").digest()
    secret = hkdf_expand_label(initial_secret, role + b" in", 32)
    return (hkdf_expand_label(secret, b"quic key", 16),
            hkdf_expand_label(secret, b"quic iv", 12),
            hkdf_expand_label(secret, b"quic hp", 16))


def hp_mask(hp_key, sample):
    # RFC 9001 Section 5.4.3 defines the header-protection mask as
    # AES-ECB over the 16-byte sample; ECB is required here, not a flaw.
    enc = Cipher(algorithms.AES(hp_key), modes.ECB()).encryptor()  # nosec
    return enc.update(sample) + enc.finalize()


def varint(value):
    if value < 64:
        return bytes([value])
    if value < 16384:
        return struct.pack("!H", value | 0x4000)
    if value < 1 << 30:
        return struct.pack("!I", value | 0x80000000)
    return struct.pack("!Q", value | 0xC000000000000000)


def read_varint(buf, pos):
    first = buf[pos]
    size = 1 << (first >> 6)
    value = first & 0x3F
    for i in range(1, size):
        value = (value << 8) | buf[pos + i]
    return value, pos + size


def extension(ext_type, data):
    return struct.pack("!H", ext_type) + struct.pack("!H", len(data)) + data


def build_client_hello(sid_len):
    """A ClientHello a QUIC server processes up to the transport parameters."""
    # legacy_version, random, legacy_session_id (the prohibited field)
    body = b"\x03\x03" + b"\x5a" * 32 + bytes([sid_len]) + b"\xa5" * sid_len
    # cipher_suites: TLS_AES_128_GCM_SHA256; compression: null
    body += b"\x00\x02\x13\x01" + b"\x01\x00"

    name = b"test.xquic.com"
    server_name = struct.pack("!H", len(name) + 3) + b"\x00" \
        + struct.pack("!H", len(name)) + name
    # supported_groups: x25519
    groups = b"\x00\x02\x00\x1d"
    # signature_algorithms: ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256,
    # rsa_pkcs1_sha256
    sig_algs = b"\x00\x06\x04\x03\x08\x04\x04\x01"
    alpn_name = b"transport"
    alpn = struct.pack("!H", len(alpn_name) + 1) \
        + bytes([len(alpn_name)]) + alpn_name
    # supported_versions: TLS 1.3
    versions = b"\x02\x03\x04"
    # key_share: x25519 with an arbitrary public key, the handshake never
    # gets far enough to use it
    key_share = b"\x00\x24" + b"\x00\x1d" + b"\x00\x20" + bytes(range(1, 33))
    # quic_transport_parameters: initial_source_connection_id (0x0f) = SCID,
    # the one parameter a client MUST send (RFC 9000 Section 7.3)
    tp = b"\x0f" + varint(len(SCID)) + SCID

    exts = (extension(0x0000, server_name) + extension(0x000a, groups)
            + extension(0x000d, sig_algs) + extension(0x0010, alpn)
            + extension(0x002b, versions) + extension(0x0033, key_share)
            + extension(0x0039, tp))
    body += struct.pack("!H", len(exts)) + exts
    return b"\x01" + struct.pack("!I", len(body))[1:] + body


def build_initial(dcid, ch, key, iv, hp):
    crypto_frame = bytes([FRAME_CRYPTO]) + varint(0) + varint(len(ch)) + ch
    # pad the payload so the whole datagram reaches 1200 bytes
    # header: first byte, version, DCID, SCID, token length, 2-byte length
    header_len = 1 + 4 + 1 + len(dcid) + 1 + len(SCID) + 1 + 2
    pn_len = 4
    payload = crypto_frame
    pad = 1200 - (header_len + pn_len + len(payload) + 16)
    if pad > 0:
        payload += b"\x00" * pad
    length = pn_len + len(payload) + 16
    header = (b"\xc3" + struct.pack("!I", 1)
              + bytes([len(dcid)]) + dcid + bytes([len(SCID)]) + SCID
              + b"\x00" + varint(length) + struct.pack("!I", 0))
    pn_offset = len(header) - pn_len
    nonce = bytes(a ^ b for a, b in zip(iv, b"\x00" * 8 + struct.pack("!I", 0)))
    ciphertext = AESGCM(key).encrypt(nonce, payload, header)
    packet = bytearray(header + ciphertext)
    sample = bytes(packet[pn_offset + 4:pn_offset + 20])
    mask = hp_mask(hp, sample)
    packet[0] ^= mask[0] & 0x0F
    for i in range(pn_len):
        packet[pn_offset + i] ^= mask[1 + i]
    return bytes(packet)


def parse_long_header_packets(datagram):
    """Yield (pkt_type, first_byte_pos, pn_offset, length) per long header packet."""
    pos = 0
    while pos + 7 <= len(datagram):
        first = datagram[pos]
        if not first & 0x80:
            return  # short header: no Initial keys apply
        ptype = (first & 0x30) >> 4
        p = pos + 1 + 4
        p += 1 + datagram[p]  # DCID
        p += 1 + datagram[p]  # SCID
        if ptype == PKT_INITIAL:
            _token_len, p = read_varint(datagram, p)
            p += _token_len
        elif ptype == 3:  # Retry has no length or packet number
            return
        length, pn_offset = read_varint(datagram, p)
        yield ptype, pos, pn_offset, length
        pos = pn_offset + length


def unprotect_initial(datagram, pkt, key, iv, hp):
    """Decrypt one Initial packet of a datagram, return plaintext or None."""
    _ptype, first, pn_offset, length = pkt
    sample = datagram[pn_offset + 4:pn_offset + 20]
    if pn_offset + length > len(datagram) or len(sample) < 16:
        return None
    mask = hp_mask(hp, sample)
    header = bytearray(datagram[first:pn_offset])
    header[0] ^= mask[0] & 0x0F
    pn_len = (header[0] & 0x03) + 1
    pn_bytes = bytes(datagram[pn_offset + i] ^ mask[1 + i]
                     for i in range(pn_len))
    header += pn_bytes
    nonce = bytes(a ^ b for a, b in
                  zip(iv, b"\x00" * (12 - pn_len) + pn_bytes))
    ciphertext = datagram[pn_offset + pn_len:pn_offset + length]
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, bytes(header))
    except Exception:
        return None


def parse_frames(plaintext):
    """Return (close_error_codes, crypto_frame_count) of an Initial packet."""
    closes, cryptos = [], 0
    pos = 0
    while pos < len(plaintext):
        ftype, pos = read_varint(plaintext, pos)
        if ftype == 0x00:  # PADDING
            continue
        if ftype == FRAME_CONNECTION_CLOSE:
            error, pos = read_varint(plaintext, pos)
            _frame_type, pos = read_varint(plaintext, pos)
            reason_len, pos = read_varint(plaintext, pos)
            pos += reason_len
            closes.append(error)
        elif ftype in (0x02, 0x03):  # ACK
            _largest, pos = read_varint(plaintext, pos)
            _delay, pos = read_varint(plaintext, pos)
            range_count, pos = read_varint(plaintext, pos)
            _first_range, pos = read_varint(plaintext, pos)
            for _ in range(range_count):
                _gap, pos = read_varint(plaintext, pos)
                _range, pos = read_varint(plaintext, pos)
            if ftype == 0x03:
                for _ in range(3):
                    _ecn, pos = read_varint(plaintext, pos)
        elif ftype == FRAME_CRYPTO:
            _offset, pos = read_varint(plaintext, pos)
            clen, pos = read_varint(plaintext, pos)
            pos += clen
            cryptos += 1
        else:
            # unknown frame: cannot continue parsing safely
            break
    return closes, cryptos


def probe(host, port, timeout, dcid, sid_len):
    """Send one ClientHello, return (close_error, crypto_frames, hsk_packets)."""
    cli_key, cli_iv, cli_hp = initial_keys(dcid, b"client")
    svr_key, svr_iv, svr_hp = initial_keys(dcid, b"server")

    packet = build_initial(dcid, build_client_hello(sid_len),
                           cli_key, cli_iv, cli_hp)

    close_error, crypto_frames, hsk_packets = None, 0, 0
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (host, port))
        while True:
            try:
                datagram, _ = sock.recvfrom(65535)
            except socket.timeout:
                break
            # keep listening briefly for packets sent after the first one
            sock.settimeout(0.5)
            for pkt in parse_long_header_packets(datagram):
                ptype = pkt[0]
                if ptype == PKT_HANDSHAKE:
                    hsk_packets += 1
                elif ptype != PKT_INITIAL:
                    continue
                plaintext = unprotect_initial(datagram, pkt, svr_key, svr_iv,
                                              svr_hp)
                if plaintext is None:
                    continue
                closes, cryptos = parse_frames(plaintext)
                crypto_frames += cryptos
                if closes:
                    close_error = closes[0]
    finally:
        sock.close()
    return close_error, crypto_frames, hsk_packets


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--timeout", type=float, default=3.0)
    args = parser.parse_args()

    # control: with an empty legacy_session_id the server starts the handshake
    close_error, crypto_frames, hsk_packets = probe(
        args.host, args.port, args.timeout, DCID_CONTROL, 0)
    if close_error is not None or crypto_frames == 0:
        print(MARKER + "control_no_server_hello|close_error:%s|crypto_frames:%d|"
              % ("none" if close_error is None else "0x%x" % close_error,
                 crypto_frames))
        return 1

    close_error, crypto_frames, hsk_packets = probe(
        args.host, args.port, args.timeout, DCID, 32)

    if close_error is None:
        print(MARKER + "no_connection_close|crypto_frames:%d|hsk_packets:%d|"
              % (crypto_frames, hsk_packets))
        return 1
    if close_error != 0x0A or crypto_frames:
        print(MARKER + "close_error:0x%x|crypto_frames:%d|hsk_packets:%d|"
              % (close_error, crypto_frames, hsk_packets))
        return 1
    # the CONNECTION_CLOSE was read from an Initial packet, see probe()
    print(MARKER + "close_error:0x%x|cc_pkt:initial|crypto_frames:%d|hsk_packets:%d|"
          % (close_error, crypto_frames, hsk_packets))
    return 0


if __name__ == "__main__":
    sys.exit(main())
