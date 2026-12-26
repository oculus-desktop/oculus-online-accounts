/*
 * Oculus Desktop accounts: what answers GetAccessToken. SPDX-License-Identifier: LGPL-2.0-or-later
 *
 * The account's own tokens never leave this class but for the server. Each caller gets one that is exchanged
 * for it.
 */
namespace GoaOculus {
    /* An account's secrets, as they are kept in the keyring */
    public class Credentials {
        public string access_token;
        /* Seconds since 1970 */
        public int64 expires_at;
        public string refresh_token;
        public string key_pem;

        public Credentials.from_variant (Variant variant) throws Error {
            var values = new VariantDict (variant);
            if (!values.lookup ("access_token", "s", out access_token)
                || !values.lookup ("refresh_token", "s", out refresh_token)
                || !values.lookup ("dpop_key", "s", out key_pem)) {
                throw new Error.NOT_AUTHORIZED ("Sign in to the account again");
            }

            values.lookup ("expires_at", "x", out expires_at);
        }

        public Credentials (TokenResponse tokens, string key_pem) {
            this.key_pem = key_pem;
            refresh_token = tokens.refresh_token;
            update (tokens);
        }

        /* The new refresh token has to be kept: using the old one again signs the person out */
        public void update (TokenResponse tokens) {
            access_token = tokens.access_token;
            expires_at = get_real_time () / TimeSpan.SECOND + tokens.expires_in;
            if (tokens.refresh_token != null) {
                refresh_token = tokens.refresh_token;
            }
        }

        public Variant to_variant () {
            var values = new VariantDict ();
            values.insert_value ("access_token", new Variant.string (access_token));
            values.insert_value ("expires_at", new Variant.int64 (expires_at));
            values.insert_value ("refresh_token", new Variant.string (refresh_token));
            values.insert_value ("dpop_key", new Variant.string (key_pem));
            return values.end ();
        }
    }

    public interface CredentialStore : Object {
        public abstract Variant load (Cancellable? cancellable) throws GLib.Error;
        public abstract void save (Variant credentials, Cancellable? cancellable) throws GLib.Error;
    }

    /* The window where the person allows an app */
    public interface Approval : Object {
        public abstract bool closed { get; }
        public abstract void close ();
    }

    public interface ApprovalUi : Object {
        public abstract Approval open (string uri) throws GLib.Error;
    }

    public class Token {
        public string value;
        /* Seconds, from when it was handed out */
        public int expires_in;
    }

    private class CachedToken {
        public string value;
        /* Monotonic time */
        public int64 expires;
    }

    /* One wait for the person, shared by every call that needs it */
    private class Wait {
        public int waiters;
        public bool done;
        public CachedToken? token;
        public GLib.Error? error;
        public Cancellable stop = new Cancellable ();
    }

    public class Broker : Object {
        /* A token with less than this left is replaced */
        public const int MARGIN = 60;

        private Server server;
        private CredentialStore store;
        private ApprovalUi ui;
        private CallerCache cache = new CallerCache ();

        /* One refresh at a time */
        private Mutex refresh_lock = Mutex ();
        private Mutex state_lock = Mutex ();
        private Cond state_changed = Cond ();
        private HashTable<string, Wait> waits = new HashTable<string, Wait> (str_hash, str_equal);

        /* Seconds between two tries while the person decides */
        public int poll_interval = 3;

        public Broker (Server server, CredentialStore store, ApprovalUi ui) {
            this.server = server;
            this.store = store;
            this.ui = ui;
        }

        /* The account's own access token, refreshed when it runs out, with the client that may use it.
         * Only for this library: it never goes to a caller. */
        public string subject_token (
            out TokenClient client,
            out int expires_in,
            Cancellable? cancellable = null
        ) throws GLib.Error {
            refresh_lock.lock ();
            try {
                var credentials = new Credentials.from_variant (store.load (cancellable));
                client = new TokenClient (server, DeviceKey.from_pem (credentials.key_pem));

                var now = get_real_time () / TimeSpan.SECOND;
                if (credentials.expires_at - now < MARGIN) {
                    /* Not cancellable: once the server has the old refresh token, the new one must be saved */
                    credentials.update (client.refresh (credentials.refresh_token));
                    store.save (credentials.to_variant (), null);
                    now = get_real_time () / TimeSpan.SECOND;
                }

                expires_in = (int) (credentials.expires_at - now);
                return credentials.access_token;
            } finally {
                refresh_lock.unlock ();
            }
        }

        /* A token for the target. Blocks while the person decides, until the caller's cancellable says it has
         * gone. */
        public Token access_token (Target target, Cancellable? cancellable = null) throws GLib.Error {
            var cached = cache.lookup (target.key);
            if (cached != null) {
                return handed_out (cached);
            }

            var result = try_exchange (target, cancellable);
            if (result.token != null) {
                return handed_out (cache.add (target.key, result.token));
            }

            return handed_out (wait_for_approval (target, result, cancellable));
        }

        private static Token handed_out (CachedToken token) {
            var left = (token.expires - get_monotonic_time ()) / TimeSpan.SECOND;
            return new Token () { value = token.value, expires_in = (int) int64.max (left, 0) };
        }

        private ExchangeResult try_exchange (Target target, Cancellable? cancellable) throws GLib.Error {
            TokenClient client;
            int expires_in;
            var subject = subject_token (out client, out expires_in, cancellable);
            return client.exchange (subject, target, cancellable);
        }

        private CachedToken wait_for_approval (
            Target target,
            ExchangeResult first,
            Cancellable? cancellable
        ) throws GLib.Error {
            state_lock.lock ();
            var wait = waits[target.key];
            if (wait == null) {
                if (first.interaction == null) {
                    state_lock.unlock ();
                    throw new Error.FAILED ("The server did not say where to allow this app");
                }

                wait = new Wait ();
                waits[target.key] = wait;
                var started = wait;
                new Thread<void> ("oculus-approval", () => poll (target, started, first.interaction));
            }

            wait.waiters++;
            while (!wait.done && !(cancellable != null && cancellable.is_cancelled ())) {
                state_changed.wait_until (state_lock, get_monotonic_time () + 200 * TimeSpan.MILLISECOND);
            }

            wait.waiters--;
            var done = wait.done;
            if (!done && wait.waiters == 0) {
                /* Nobody is left to hand the token to */
                wait.stop.cancel ();
                if (waits[target.key] == wait) {
                    waits.remove (target.key);
                }
            }

            state_lock.unlock ();

            if (!done) {
                throw new IOError.CANCELLED ("The app stopped waiting");
            }

            if (wait.error != null) {
                throw wait.error.copy ();
            }

            return wait.token;
        }

        private void poll (Target target, Wait wait, Interaction interaction) {
            CachedToken? token = null;
            GLib.Error? failure = null;
            Approval? window = null;

            try {
                window = ui.open (interaction.uri);
                var deadline = get_monotonic_time () + interaction.expires_in * TimeSpan.SECOND;
                var interval = poll_interval;

                while (token == null) {
                    pause (interval, wait.stop, window);
                    wait.stop.set_error_if_cancelled ();

                    /* Looked at before the try, so that allowing and then closing at once still counts */
                    var closed = window.closed;
                    var result = try_exchange (target, wait.stop);
                    if (result.token != null) {
                        token = cache.add (target.key, result.token);
                    } else if (closed) {
                        throw new Error.NOT_AUTHORIZED ("The app was not allowed");
                    } else if (get_monotonic_time () > deadline) {
                        throw new Error.NOT_AUTHORIZED ("Nobody allowed the app in time");
                    } else if (result.slow_down) {
                        interval += 5;
                    }
                }
            } catch (GLib.Error e) {
                failure = e;
            }

            if (window != null) {
                window.close ();
            }

            state_lock.lock ();
            wait.token = token;
            wait.error = failure;
            wait.done = true;
            if (waits[target.key] == wait) {
                waits.remove (target.key);
            }

            state_changed.broadcast ();
            state_lock.unlock ();
        }

        /* Sleeps, but not past the window closing or everybody leaving */
        private static void pause (int seconds, Cancellable stop, Approval window) {
            var until = get_monotonic_time () + seconds * TimeSpan.SECOND;
            var was_closed = window.closed;
            while (get_monotonic_time () < until && !stop.is_cancelled () && window.closed == was_closed) {
                Thread.usleep (50 * 1000);
            }
        }
    }

    /* Tokens already exchanged, kept in memory only */
    private class CallerCache {
        private Mutex mutex = Mutex ();
        private HashTable<string, CachedToken> tokens = new HashTable<string, CachedToken> (str_hash, str_equal);

        public CachedToken? lookup (string key) {
            mutex.lock ();
            var token = tokens[key];
            if (token != null && token.expires - get_monotonic_time () < Broker.MARGIN * TimeSpan.SECOND) {
                tokens.remove (key);
                token = null;
            }

            mutex.unlock ();
            return token;
        }

        public CachedToken add (string key, TokenResponse response) {
            var token = new CachedToken () {
                value = response.access_token,
                expires = get_monotonic_time () + response.expires_in * TimeSpan.SECOND
            };
            mutex.lock ();
            tokens[key] = token;
            mutex.unlock ();
            return token;
        }
    }
}
