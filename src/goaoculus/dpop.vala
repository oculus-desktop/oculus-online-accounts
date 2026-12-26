/*
 * Oculus Desktop accounts: the device key and DPoP proofs (RFC 9449). SPDX-License-Identifier: LGPL-2.0-or-later
 */
namespace GoaOculus {
    private const int P256_SIZE = 32;

    /* The ES256 key pair that ties an account's tokens to this computer */
    public class DeviceKey {
        private GoaOculusTls.PrivateKey key;

        private DeviceKey (owned GoaOculusTls.PrivateKey key) {
            this.key = (owned) key;
        }

        public static DeviceKey generate () throws Error {
            GoaOculusTls.PrivateKey key;
            check (GoaOculusTls.PrivateKey.init (out key));
            check (key.generate (GoaOculusTls.PK_ECDSA, GoaOculusTls.BITS_P256, 0));
            return new DeviceKey ((owned) key);
        }

        public static DeviceKey from_pem (string pem) throws Error {
            GoaOculusTls.X509Key x509;
            check (GoaOculusTls.X509Key.init (out x509));
            var data = GoaOculusTls.Datum () { data = (uint8*) pem, size = (uint) pem.length };
            check (x509.import (&data, GoaOculusTls.FORMAT_PEM));

            GoaOculusTls.PrivateKey key;
            check (GoaOculusTls.PrivateKey.init (out key));
            /* Copied: without the flag the key would point into x509, which goes away here */
            check (key.import_x509 (x509, GoaOculusTls.IMPORT_COPY));
            return new DeviceKey ((owned) key);
        }

        public string to_pem () throws Error {
            GoaOculusTls.X509Key x509;
            check (key.export_x509 (out x509));

            var data = GoaOculusTls.Datum ();
            check (x509.export (GoaOculusTls.FORMAT_PEM, &data));
            var pem = ((string) data.data).substring (0, (long) data.size);
            GoaOculusTls.free (data.data);
            return pem;
        }

        /* The public key's coordinates, base64url */
        public void get_public_point (out string x, out string y) throws Error {
            GoaOculusTls.PublicKey public_key;
            check (GoaOculusTls.PublicKey.init (out public_key));
            check (public_key.import_privkey (key, 0, 0));

            int curve = 0;
            var raw_x = GoaOculusTls.Datum ();
            var raw_y = GoaOculusTls.Datum ();
            check (public_key.export_ecc_raw (&curve, &raw_x, &raw_y));
            x = base64url_encode (take_integer (raw_x));
            y = base64url_encode (take_integer (raw_y));
        }

        /* A proof for one request: never send it twice */
        public string proof (string method, string url) throws Error {
            string x, y;
            get_public_point (out x, out y);

            var header = new Json.Builder ();
            header.begin_object ();
            header.set_member_name ("typ").add_string_value ("dpop+jwt");
            header.set_member_name ("alg").add_string_value ("ES256");
            header.set_member_name ("jwk").begin_object ();
            header.set_member_name ("kty").add_string_value ("EC");
            header.set_member_name ("crv").add_string_value ("P-256");
            header.set_member_name ("x").add_string_value (x);
            header.set_member_name ("y").add_string_value (y);
            header.end_object ();
            header.end_object ();

            var claims = new Json.Builder ();
            claims.begin_object ();
            claims.set_member_name ("htm").add_string_value (method);
            claims.set_member_name ("htu").add_string_value (url);
            claims.set_member_name ("iat").add_int_value (GLib.get_real_time () / TimeSpan.SECOND);
            claims.set_member_name ("jti").add_string_value (random_token (16));
            claims.end_object ();

            var signed = base64url_encode (Json.to_string (header.get_root (), false).data) + "."
                + base64url_encode (Json.to_string (claims.get_root (), false).data);
            return signed + "." + base64url_encode (sign (signed.data));
        }

        /* The signature as JWS wants it: r and s, 32 bytes each, instead of GnuTLS' DER */
        private uint8[] sign (uint8[] data) throws Error {
            var input = GoaOculusTls.Datum () { data = data, size = data.length };
            var der = GoaOculusTls.Datum ();
            check (key.sign_data (GoaOculusTls.DIGEST_SHA256, 0, &input, &der));

            var r = GoaOculusTls.Datum ();
            var s = GoaOculusTls.Datum ();
            var result = GoaOculusTls.decode_rs_value (&der, &r, &s);
            GoaOculusTls.free (der.data);
            check (result);

            var signature = new uint8[2 * P256_SIZE];
            var first = take_integer (r);
            var second = take_integer (s);
            Memory.copy (signature, first, P256_SIZE);
            Memory.copy (&signature[P256_SIZE], second, P256_SIZE);
            return signature;
        }

        /* A big-endian integer of GnuTLS, without its sign byte and padded to the curve's size; frees it */
        private static uint8[] take_integer (GoaOculusTls.Datum value) {
            var number = new uint8[P256_SIZE];
            uint skip = value.size > P256_SIZE ? value.size - P256_SIZE : 0;
            uint length = value.size - skip;
            Memory.copy (&number[P256_SIZE - length], &value.data[skip], length);
            GoaOculusTls.free (value.data);
            return number;
        }
    }
}
