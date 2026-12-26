/*
 * Oculus Desktop accounts: signing in (authorization code with PKCE). SPDX-License-Identifier: LGPL-2.0-or-later
 */
namespace GoaOculus {
    /* Who signed in, from the ID token */
    public class Identity {
        public string subject;
        /* What to call the account: an address or a user name */
        public string name;
    }

    /* One sign-in: its state, nonce and verifier are used once */
    public class SignIn {
        private Server server;
        private string state;
        private string nonce;
        private string verifier;

        public SignIn (Server server) throws Error {
            this.server = server;
            state = random_token ();
            nonce = random_token ();
            verifier = random_token ();
        }

        public string authorization_uri () {
            return "%s/authorize?response_type=code&client_id=%s&redirect_uri=%s&scope=%s&state=%s&nonce=%s"
                .printf (
                    server.issuer,
                    Uri.escape_string (server.client_id),
                    Uri.escape_string (server.redirect_uri),
                    Uri.escape_string (SCOPES),
                    state,
                    nonce
                ) + "&code_challenge=%s&code_challenge_method=S256".printf (code_challenge (verifier));
        }

        public bool is_callback (string uri) {
            return uri == server.redirect_uri || uri.has_prefix (server.redirect_uri + "?");
        }

        /* Trades the callback for tokens */
        public TokenResponse finish (
            string callback,
            TokenClient client,
            out Identity identity,
            GLib.Cancellable? cancellable = null
        ) throws GLib.Error {
            identity = null;
            if (!is_callback (callback)) {
                throw new Error.NOT_AUTHORIZED ("That is not the answer to this sign-in");
            }

            var question = callback.index_of_char ('?');
            var query = question < 0 ? "" : callback.substring (question + 1);
            var fields = Uri.parse_params (query, -1, "&", UriParamsFlags.WWW_FORM);
            if (fields["state"] != state) {
                throw new Error.NOT_AUTHORIZED ("That is not the answer to this sign-in");
            }

            if (fields["error"] != null) {
                throw new Error.NOT_AUTHORIZED ("%s", fields["error_description"] ?? fields["error"]);
            }

            if (fields["code"] == null) {
                throw new Error.FAILED ("The server sent no code");
            }

            var tokens = client.exchange_code (fields["code"], verifier, cancellable);
            if (tokens.refresh_token == null) {
                throw new Error.FAILED (
                    "The server sent no refresh token: the client needs the offline_access scope"
                );
            }

            identity = read_identity (tokens.id_token);
            return tokens;
        }

        /* The ID token came straight from the token endpoint over TLS, so its claims are checked, not its
         * signature (OpenID Connect Core 3.1.3.7). */
        private Identity read_identity (string? id_token) throws Error {
            var parts = (id_token ?? "").split (".");
            if (parts.length != 3) {
                throw new Error.FAILED ("The server sent no ID token");
            }

            var payload = base64url_decode (parts[1]);
            var parser = new Json.Parser ();
            try {
                parser.load_from_data ((string) payload, payload.length);
            } catch (GLib.Error e) {
                throw new Error.FAILED ("The ID token cannot be read");
            }

            var root = parser.get_root ();
            if (root == null || root.get_node_type () != Json.NodeType.OBJECT) {
                throw new Error.FAILED ("The ID token cannot be read");
            }

            var claims = root.get_object ();
            var audience = claims.get_member ("aud");
            bool for_us = false;
            if (audience != null && audience.get_node_type () == Json.NodeType.ARRAY) {
                foreach (var node in audience.get_array ().get_elements ()) {
                    for_us = for_us || node.get_string () == server.client_id;
                }
            } else {
                for_us = claim (claims, "aud") == server.client_id;
            }

            if (claim (claims, "iss") != server.issuer
                || !for_us
                || claim (claims, "nonce") != nonce
                || claims.get_int_member_with_default ("exp", 0) <= get_real_time () / TimeSpan.SECOND) {
                throw new Error.NOT_AUTHORIZED ("The ID token is not the one asked for");
            }

            var subject = claim (claims, "sub");
            if (subject == null) {
                throw new Error.FAILED ("The ID token names nobody");
            }

            var name = claim (claims, "email") ?? claim (claims, "preferred_username")
                ?? claim (claims, "name") ?? subject;
            return new Identity () { subject = subject, name = name };
        }

        private static unowned string? claim (Json.Object claims, string name) {
            var node = claims.get_member (name);
            if (node == null || node.get_value_type () != typeof (string)) {
                return null;
            }

            return claims.get_string_member (name);
        }
    }
}
