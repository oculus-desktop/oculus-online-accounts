/*
 * Oculus Desktop accounts: the requests to the authorization server. SPDX-License-Identifier: LGPL-2.0-or-later
 */
namespace GoaOculus {
    public const string SCOPES = "openid profile offline_access token_exchange";

    public class Server {
        public string issuer { get; private set; }
        public string client_id { get; private set; }
        public string redirect_uri { get; private set; }

        public Server (string issuer, string client_id, string redirect_uri) {
            this.issuer = issuer;
            this.client_id = client_id;
            this.redirect_uri = redirect_uri;
        }

        public string token_uri {
            owned get { return issuer + "/token"; }
        }

        /* Whether a page belongs to the server, and so may be shown to approve a request */
        public bool owns (string uri) {
            return uri.has_prefix (issuer + "/");
        }
    }

    /* Who a token is for: a Flatpak app, or the client a program of the OS declares */
    public class Target {
        public string parameter { get; private set; }
        public string value { get; private set; }

        private Target (string parameter, string value) {
            this.parameter = parameter;
            this.value = value;
        }

        public Target.flatpak (string app_id) {
            this ("flatpak_app_id", app_id);
        }

        public Target.client (string client_id) {
            this ("audience", client_id);
        }

        public string key {
            owned get { return parameter + "=" + value; }
        }
    }

    public class TokenResponse {
        public string access_token;
        public string? refresh_token;
        public string? id_token;
        /* Seconds */
        public int64 expires_in;
    }

    /* The person has to allow this app first */
    public class Interaction {
        public string uri;
        public int64 expires_in;
    }

    /* One answer to a token exchange: exactly one of the fields is set */
    public class ExchangeResult {
        public TokenResponse? token;
        public Interaction? interaction;
        /* Ask less often */
        public bool slow_down;
        /* Still waiting for the person, without a new page to show */
        public bool pending;
    }

    /* Every request to /token carries a proof made with the device key */
    public class TokenClient {
        public Server server { get; private set; }
        private DeviceKey key;
        private Soup.Session session;

        public TokenClient (Server server, DeviceKey key) {
            this.server = server;
            this.key = key;
            session = new Soup.Session ();
            session.timeout = 30;
        }

        public TokenResponse exchange_code (
            string code,
            string verifier,
            GLib.Cancellable? cancellable = null
        ) throws GLib.Error {
            var form = new HashTable<string, string> (str_hash, str_equal);
            form["grant_type"] = "authorization_code";
            form["code"] = code;
            form["code_verifier"] = verifier;
            form["redirect_uri"] = server.redirect_uri;
            return tokens (post (form, cancellable));
        }

        /* The refresh token in the answer replaces the one sent, which must never be used again */
        public TokenResponse refresh (string refresh_token, GLib.Cancellable? cancellable = null) throws GLib.Error {
            var form = new HashTable<string, string> (str_hash, str_equal);
            form["grant_type"] = "refresh_token";
            form["refresh_token"] = refresh_token;
            return tokens (post (form, cancellable));
        }

        public ExchangeResult exchange (
            string subject_token,
            Target target,
            GLib.Cancellable? cancellable = null
        ) throws GLib.Error {
            var form = new HashTable<string, string> (str_hash, str_equal);
            form["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange";
            form["subject_token"] = subject_token;
            form["subject_token_type"] = "urn:ietf:params:oauth:token-type:access_token";
            form[target.parameter] = target.value;

            var answer = post (form, cancellable);
            var result = new ExchangeResult ();
            switch (member (answer, "error")) {
                case null:
                    result.token = tokens (answer);
                    break;
                case "interaction_required":
                    var uri = member (answer, "interaction_uri");
                    if (uri == null || !server.owns (uri)) {
                        throw new Error.FAILED ("The server asked for approval on a page that is not its own");
                    }

                    var expires_in = answer.get_int_member_with_default ("expires_in", 600);
                    result.interaction = new Interaction () { uri = uri, expires_in = expires_in };
                    break;
                case "slow_down":
                    result.slow_down = true;
                    break;
                case "authorization_pending":
                    result.pending = true;
                    break;
                default:
                    throw failure (answer);
            }

            return result;
        }

        /* The JSON object the server answers with, errors included */
        private Json.Object post (
            HashTable<string, string> form,
            GLib.Cancellable? cancellable
        ) throws GLib.Error {
            form["client_id"] = server.client_id;

            var message = new Soup.Message ("POST", server.token_uri);
            if (message == null) {
                throw new Error.FAILED ("Invalid token endpoint %s", server.token_uri);
            }

            var body = Soup.Form.encode_hash (form);
            message.set_request_body_from_bytes (
                "application/x-www-form-urlencoded",
                new Bytes (body.data)
            );
            message.request_headers.append ("DPoP", key.proof ("POST", server.token_uri));
            /* A redirect would take the form and its secrets somewhere else */
            message.add_flags (Soup.MessageFlags.NO_REDIRECT);

            var bytes = session.send_and_read (message, cancellable);
            var parser = new Json.Parser ();
            try {
                parser.load_from_data ((string) bytes.get_data (), (ssize_t) bytes.length);
            } catch (GLib.Error e) {
                throw new Error.FAILED ("The server answered %u without JSON", message.status_code);
            }

            var root = parser.get_root ();
            if (root == null || root.get_node_type () != Json.NodeType.OBJECT) {
                throw new Error.FAILED ("The server answered %u without a JSON object", message.status_code);
            }

            var answer = root.get_object ();
            if (message.status_code != 200 && !answer.has_member ("error")) {
                throw new Error.FAILED ("The server answered %u", message.status_code);
            }

            return answer;
        }

        private static unowned string? member (Json.Object object, string name) {
            var node = object.get_member (name);
            if (node == null || node.get_value_type () != typeof (string)) {
                return null;
            }

            return object.get_string_member (name);
        }

        private static Error failure (Json.Object answer) {
            var code = member (answer, "error") ?? "error";
            var description = member (answer, "error_description") ?? code;
            if (code == "invalid_grant" || code == "invalid_client" || code == "access_denied"
                || code == "unauthorized_client" || code == "invalid_target") {
                return new Error.NOT_AUTHORIZED ("%s", description);
            }

            return new Error.FAILED ("%s", description);
        }

        private static TokenResponse tokens (Json.Object answer) throws Error {
            if (member (answer, "error") != null) {
                throw failure (answer);
            }

            var access_token = member (answer, "access_token");
            if (access_token == null) {
                throw new Error.FAILED ("The server sent no access token");
            }

            return new TokenResponse () {
                access_token = access_token,
                refresh_token = member (answer, "refresh_token"),
                id_token = member (answer, "id_token"),
                expires_in = answer.get_int_member_with_default ("expires_in", 0)
            };
        }
    }
}
