/* The parts of GnuTLS for elliptic curve signatures that gnutls.vapi, which ships with valac, does not have */
[CCode (cheader_filename = "gnutls/gnutls.h,gnutls/abstract.h,gnutls/x509.h,gnutls/crypto.h")]
namespace GoaOculusTls {
    [CCode (cname = "gnutls_datum_t", has_type_id = false, destroy_function = "")]
    public struct Datum {
        public uint8* data;
        public uint size;
    }

    [CCode (cname = "GNUTLS_PRIVKEY_IMPORT_COPY")]
    public const uint IMPORT_COPY;
    [CCode (cname = "GNUTLS_PK_ECDSA")]
    public const int PK_ECDSA;
    [CCode (cname = "GNUTLS_CURVE_TO_BITS(GNUTLS_ECC_CURVE_SECP256R1)")]
    public const uint BITS_P256;
    [CCode (cname = "GNUTLS_DIG_SHA256")]
    public const int DIGEST_SHA256;
    [CCode (cname = "GNUTLS_X509_FMT_PEM")]
    public const int FORMAT_PEM;
    [CCode (cname = "GNUTLS_RND_KEY")]
    public const int RANDOM_KEY;

    [CCode (cname = "gnutls_free")]
    public void free (void* data);

    [CCode (cname = "gnutls_rnd")]
    public int random (int level, void* data, size_t len);

    [CCode (cname = "gnutls_strerror")]
    public unowned string strerror (int code);

    [CCode (cname = "gnutls_decode_rs_value")]
    public int decode_rs_value (Datum* signature, Datum* r, Datum* s);

    [Compact]
    [CCode (cname = "struct gnutls_x509_privkey_int", free_function = "gnutls_x509_privkey_deinit")]
    public class X509Key {
        [CCode (cname = "gnutls_x509_privkey_init")]
        public static int init (out X509Key key);
        [CCode (cname = "gnutls_x509_privkey_import")]
        public int import (Datum* data, int format);
        [CCode (cname = "gnutls_x509_privkey_export2")]
        public int export (int format, Datum* out_data);
    }

    [Compact]
    [CCode (cname = "struct gnutls_privkey_st", free_function = "gnutls_privkey_deinit")]
    public class PrivateKey {
        [CCode (cname = "gnutls_privkey_init")]
        public static int init (out PrivateKey key);
        [CCode (cname = "gnutls_privkey_generate")]
        public int generate (int algorithm, uint bits, uint flags);
        [CCode (cname = "gnutls_privkey_sign_data")]
        public int sign_data (int digest, uint flags, Datum* data, Datum* signature);
        [CCode (cname = "gnutls_privkey_export_x509")]
        public int export_x509 (out X509Key key);
        [CCode (cname = "gnutls_privkey_import_x509")]
        public int import_x509 (X509Key key, uint flags);
    }

    [Compact]
    [CCode (cname = "struct gnutls_pubkey_st", free_function = "gnutls_pubkey_deinit")]
    public class PublicKey {
        [CCode (cname = "gnutls_pubkey_init")]
        public static int init (out PublicKey key);
        [CCode (cname = "gnutls_pubkey_import_privkey")]
        public int import_privkey (PrivateKey key, uint usage, uint flags);
        [CCode (cname = "gnutls_pubkey_export_ecc_raw")]
        public int export_ecc_raw (int* curve, Datum* x, Datum* y);
    }
}
