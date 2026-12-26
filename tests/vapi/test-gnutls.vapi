/* What it takes to check a DPoP signature, which only the tests do */
[CCode (cheader_filename = "gnutls/gnutls.h,gnutls/abstract.h,gnutls/x509.h,gnutls/crypto.h")]
namespace TestTls {
    [CCode (cname = "gnutls_pubkey_t", has_type_id = false)]
    [SimpleType]
    public struct PublicKey : ulong {}

    [CCode (cname = "gnutls_datum_t", has_type_id = false, destroy_function = "")]
    public struct Datum {
        public uint8* data;
        public uint size;
    }

    [CCode (cname = "GNUTLS_ECC_CURVE_SECP256R1")]
    public const int CURVE_P256;
    [CCode (cname = "GNUTLS_SIGN_ECDSA_SHA256")]
    public const int SIGN_ECDSA_SHA256;

    [CCode (cname = "gnutls_encode_rs_value")]
    public int encode_rs_value (out Datum signature, Datum* r, Datum* s);

    [CCode (cname = "gnutls_free")]
    public void free (void* data);

    [Compact]
    [CCode (cname = "struct gnutls_pubkey_st", free_function = "gnutls_pubkey_deinit")]
    public class Key {
        [CCode (cname = "gnutls_pubkey_init")]
        public static int init (out Key key);
        [CCode (cname = "gnutls_pubkey_import_ecc_raw")]
        public int import_ecc_raw (int curve, Datum* x, Datum* y);
        [CCode (cname = "gnutls_pubkey_verify_data2")]
        public int verify_data2 (int algorithm, uint flags, Datum* data, Datum* signature);
    }
}
