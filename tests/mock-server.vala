/*
 * A stand-in for the authorization server, on a thread of its own so that requests which block can reach it.
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
namespace Mock {
    public const string CLIENT_ID = "041c3c5f-8d06-430d-914c-883004f80e03";
    public const string REDIRECT_URI = "com.oculusdesktop.onlineaccounts:/callback";

    public class MockServer : Object {
        public string issuer { get; private set; }

        /* What the tests set */
        public int64 access_lifetime = 600;
        public bool auto_approve = false;
        public bool approve_on_delegate = false;
        /* Errors that the next exchanges answer with, in order */
        public Queue<string> exchange_errors = new Queue<string> ();
        public string? interaction_uri = null;
        public int64 interaction_lifetime = 600;
        public string? id_token_override = null;
        public bool send_refresh_token = true;
        public string subject = "person-1";

        /* What the tests look at; read with the lock held by the server's thread not running a request */
        public int exchanges = 0;
        public int refreshes = 0;
        public int delegations = 0;
        public string last_proof = "";
        public string current_refresh_token = "refresh-0";

        private GenericSet<string> approved = new GenericSet<string> (str_hash, str_equal);
        private string nonce = "";
        private string challenge = "";
        private Soup.Server server;
        private MainLoop loop;
        private Thread<void> thread;
        private Mutex mutex = Mutex ();

        public MockServer (uint port = 0) throws Error {
            var context = new MainContext ();
            context.push_thread_default ();
            server = (Soup.Server) Object.new (typeof (Soup.Server));
            server.add_handler (null, handle);
            server.listen_local (port, Soup.ServerListenOptions.IPV4_ONLY);
            issuer = "http://127.0.0.1:%d".printf (server.get_uris ().data.get_port ());
            context.pop_thread_default ();

            loop = new MainLoop (context);
            thread = new Thread<void> ("mock-server", () => {
                context.push_thread_default ();
                loop.run ();
                context.pop_thread_default ();
            });
        }

        public void stop () {
            var source = new IdleSource ();
            source.set_callback (() => {
                server.disconnect ();
                loop.quit ();
                return Source.REMOVE;
            });
            source.attach (loop.get_context ());
            thread.join ();
        }

        public void approve (string target) {
            mutex.lock ();
            approved.add (target);
            mutex.unlock ();
        }

        private void handle (
            Soup.Server server,
            Soup.ServerMessage message,
            string path,
            HashTable<string, string>? query
        ) {
            mutex.lock ();
            try {
                switch (path) {
                    case "/authorize":
                        authorize (message, query);
                        break;
                    case "/token":
                        token (message);
                        break;
                    case "/delegate":
                        delegations++;
                        if (approve_on_delegate) {
                            approved.add (query["request"]);
                        }

                        message.set_response (
                            "text/html",
                            Soup.MemoryUse.COPY,
                            "<p>Allow this app?</p><a href=\"/other\" target=\"_blank\">More</a>".data
                        );
                        message.set_status (200, null);
                        break;
                    default:
                        message.set_status (404, null);
                        break;
                }
            } finally {
                mutex.unlock ();
            }
        }

        private void authorize (Soup.ServerMessage message, HashTable<string, string> query) {
            nonce = query["nonce"];
            challenge = query["code_challenge"];
            message.set_redirect (
                302,
                "%s?code=the-code&state=%s".printf (query["redirect_uri"], Uri.escape_string (query["state"]))
            );
        }

        private void answer (Soup.ServerMessage message, uint status, string json) {
            message.set_status (status, null);
            message.set_response ("application/json", Soup.MemoryUse.COPY, json.data);
        }

        private void fail (Soup.ServerMessage message, string error) {
            answer (message, 400, "{\"error\":\"%s\"}".printf (error));
        }

        private void token (Soup.ServerMessage message) {
            last_proof = message.get_request_headers ().get_one ("DPoP") ?? "";
            var body = (string) message.get_request_body ().flatten ().get_data ();
            var form = Soup.Form.decode (body.substring (0, (long) message.get_request_body ().length));
            if (last_proof == "" || form["client_id"] != CLIENT_ID) {
                fail (message, "invalid_client");
                return;
            }

            switch (form["grant_type"]) {
                case "authorization_code":
                    if (form["code"] != "the-code"
                        || (challenge != "" && GoaOculus.code_challenge (form["code_verifier"]) != challenge)) {
                        fail (message, "invalid_grant");
                        return;
                    }

                    issue (message, id_token_override ?? id_token (nonce));
                    break;
                case "refresh_token":
                    if (form["refresh_token"] != current_refresh_token) {
                        fail (message, "invalid_grant");
                        return;
                    }

                    refreshes++;
                    issue (message, null);
                    break;
                case "urn:ietf:params:oauth:grant-type:token-exchange":
                    exchange (message, form["flatpak_app_id"] ?? form["audience"]);
                    break;
                default:
                    fail (message, "unsupported_grant_type");
                    break;
            }
        }

        private void issue (Soup.ServerMessage message, string? identity) {
            current_refresh_token = "refresh-%d".printf (refreshes + 1);
            var json = "{\"access_token\":\"subject-%d\",\"expires_in\":%s".printf (
                refreshes,
                access_lifetime.to_string ()
            );
            if (send_refresh_token) {
                json += ",\"refresh_token\":\"%s\"".printf (current_refresh_token);
            }

            if (identity != null) {
                json += ",\"id_token\":\"%s\"".printf (identity);
            }

            answer (message, 200, json + "}");
        }

        public string id_token (string for_nonce, string? claims = null) {
            var payload = claims ?? (
                "{\"iss\":\"%s\",\"aud\":\"%s\",\"nonce\":\"%s\",\"sub\":\"%s\",\"email\":\"%s@example.com\"," +
                "\"exp\":%s}"
            ).printf (
                issuer,
                CLIENT_ID,
                for_nonce,
                subject,
                subject,
                (get_real_time () / TimeSpan.SECOND + 600).to_string ()
            );
            return "e30.%s.sig".printf (GoaOculus.base64url_encode (payload.data));
        }

        private void exchange (Soup.ServerMessage message, string target) {
            exchanges++;
            var error = exchange_errors.pop_head ();
            if (error != null) {
                fail (message, error);
                return;
            }

            if (!auto_approve && !(target in approved)) {
                answer (
                    message,
                    400,
                    "{\"error\":\"interaction_required\",\"interaction_uri\":\"%s\",\"expires_in\":%s}".printf (
                        interaction_uri ?? "%s/delegate?request=%s".printf (issuer, Uri.escape_string (target)),
                        interaction_lifetime.to_string ()
                    )
                );
                return;
            }

            answer (message, 200, "{\"access_token\":\"token-for-%s\",\"expires_in\":600}".printf (target));
        }
    }
}
