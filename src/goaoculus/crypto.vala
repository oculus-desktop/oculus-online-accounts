/*
 * Oculus Desktop accounts: base64url, random values and hashes. SPDX-License-Identifier: LGPL-2.0-or-later
 */
namespace GoaOculus {
    public string base64url_encode (uint8[] data) {
        return GLib.Base64.encode (data).replace ("+", "-").replace ("/", "_").replace ("=", "");
    }

    public uint8[] base64url_decode (string text) {
        var padded = new StringBuilder (text.replace ("-", "+").replace ("_", "/"));
        while (padded.len % 4 != 0) {
            padded.append_c ('=');
        }

        return GLib.Base64.decode (padded.str);
    }

    /* A new unguessable value, for state, nonce, jti and PKCE verifiers */
    public string random_token (int bytes = 32) throws Error {
        var data = new uint8[bytes];
        check (GoaOculusTls.random (GoaOculusTls.RANDOM_KEY, data, data.length));
        return base64url_encode (data);
    }

    public uint8[] sha256 (uint8[] data) {
        var checksum = new GLib.Checksum (GLib.ChecksumType.SHA256);
        checksum.update (data, data.length);
        var digest = new uint8[32];
        size_t length = digest.length;
        checksum.get_digest (digest, ref length);
        return digest;
    }

    /* The S256 code challenge of a PKCE verifier */
    public string code_challenge (string verifier) {
        return base64url_encode (sha256 (verifier.data));
    }

    internal void check (int result) throws Error {
        if (result < 0) {
            throw new Error.FAILED ("GnuTLS: %s", GoaOculusTls.strerror (result));
        }
    }
}
