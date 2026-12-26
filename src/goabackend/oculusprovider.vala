/*
 * The Oculus Desktop provider. SPDX-License-Identifier: LGPL-2.0-or-later
 *
 * Unlike the other OAuth 2.0 providers, GetAccessToken never hands out the account's own token: each caller gets
 * one exchanged for it.
 */
namespace Goa {
    public class OculusProvider : Goa.Provider {
        /* The account's web session, in accounts.conf and, once loaded, on its object */
        private const string SESSION_KEY = "OculusSession";
        private const string SESSION_DATA = "goa-oculus-session";

        /* GoaDialogState */
        private const int DIALOG_BUSY = 2;
        private const int DIALOG_DONE = 4;

        /* The daemon makes a provider per call, so what lasts is kept by account */
        private static Mutex brokers_lock;
        private static HashTable<string, GoaOculus.Broker>? brokers;

        static construct {
            GLib.IOExtensionPoint.implement (PROVIDER_EXTENSION_POINT_NAME, typeof (OculusProvider), "oculus", 0);
        }

        public override unowned string get_provider_type () {
            return "oculus";
        }

        public override string get_provider_name (Goa.Object? object) {
            return _("Oculus Desktop");
        }

        public override ProviderGroup get_provider_group () {
            return ProviderGroup.BRANDED;
        }

        internal override ProviderFeatures list_provider_features () {
            return ProviderFeatures.BRANDED;
        }

        private static GoaOculus.Server server () {
            return new GoaOculus.Server (ISSUER, CLIENT_ID, REDIRECT_URI);
        }

        /* Signing in */

        public override void add_account (
            Goa.Client client,
            Gtk.Widget? parent,
            GLib.Cancellable? cancellable,
            GLib.AsyncReadyCallback callback
        ) {
            var task = new GLib.Task (this, cancellable, callback);
            task.set_check_cancellable (false);
            sign_in (client, null, parent, task);
        }

        public override void refresh_account (
            Goa.Client client,
            Goa.Object object,
            Gtk.Widget? parent,
            GLib.Cancellable? cancellable,
            GLib.AsyncReadyCallback callback
        ) {
            var task = new GLib.Task (this, cancellable, callback);
            task.set_check_cancellable (false);
            sign_in (client, object, parent, task);
        }

        /* Shows the server's sign-in page and finishes the task with what comes of it; object is the account
         * signing in again, if it is one */
        private void sign_in (Goa.Client client, Goa.Object? object, Gtk.Widget? parent, GLib.Task task) {
            unowned var dialog = dialog_new_full (this, client, parent, 480, 680);

            try {
                var existing = object != null ? util_lookup_keyfile_string (object, SESSION_KEY) : null;
                var flow = new OculusSignIn (
                    this,
                    client,
                    object,
                    dialog,
                    task,
                    server (),
                    existing != null
                        ? new GoaOculus.WebSession.named (existing)
                        : new GoaOculus.WebSession ()
                );
                flow.start ();
                task_run_in_dialog (task, dialog);
            } catch (GLib.Error e) {
                task_run_in_dialog (task, dialog);
                task_return_error (task, e.copy ());
            }
        }

        /* One showing of the sign-in page. The dialog's page keeps it alive. */
        private class OculusSignIn : GLib.Object {
            private Goa.OculusProvider provider;
            private Goa.Client client;
            private Goa.Object? object;
            private unowned Gtk.Widget dialog;
            private GLib.Task task;
            private GoaOculus.Server server;
            private GoaOculus.WebSession session;
            private GoaOculus.SignIn sign_in;
            private GoaOculus.DeviceKey key;
            private bool answered;

            public OculusSignIn (
                Goa.OculusProvider provider,
                Goa.Client client,
                Goa.Object? object,
                Gtk.Widget dialog,
                GLib.Task task,
                GoaOculus.Server server,
                GoaOculus.WebSession session
            ) throws GLib.Error {
                this.provider = provider;
                this.client = client;
                this.object = object;
                this.dialog = dialog;
                this.task = task;
                this.server = server;
                this.session = session;
                sign_in = new GoaOculus.SignIn (server);
                key = GoaOculus.DeviceKey.generate ();
            }

            public void start () {
                var page = new GoaOculus.WebPage (session, sign_in.authorization_uri (), server.redirect_uri);
                page.callback_reached.connect (on_callback);
                page.set_data<OculusSignIn> ("goa-oculus-sign-in", this);
                dialog_push_content (dialog, null, page);

                /* A new account's session is of no use if the account is not made */
                if (object == null) {
                    task.notify["completed"].connect (discard_unused_session);
                    task.set_data<OculusSignIn> ("goa-oculus-sign-in", this);
                }
            }

            private void discard_unused_session () {
                if (task.had_error ()) {
                    session.delete ();
                }
            }

            private void on_callback (string uri) {
                if (answered) {
                    return;
                }

                answered = true;
                finish.begin (uri);
            }

            private bool dismissed () {
                return dialog_get_state (dialog) == DIALOG_DONE;
            }

            private async void finish (string uri) {
                /* The dialog may go, and take the page with it, while we wait for the server */
                var keep = this;
                dialog_set_state (dialog, DIALOG_BUSY);

                try {
                    GoaOculus.Identity? identity = null;
                    GoaOculus.TokenResponse? tokens = null;
                    yield run_in_thread (() => {
                        var token_client = new GoaOculus.TokenClient (server, key);
                        tokens = sign_in.finish (uri, token_client, out identity);
                    });

                    if (dismissed ()) {
                        return;
                    }

                    var credentials = new GoaOculus.Credentials (tokens, key.to_pem ()).to_variant ();
                    if (object == null) {
                        yield keep.add (identity, credentials);
                    } else {
                        yield keep.update (identity, credentials);
                    }
                } catch (GLib.Error e) {
                    if (!dismissed ()) {
                        task_return_error (task, to_goa_error (e));
                    }
                }
            }

            private async void add (GoaOculus.Identity identity, Variant credentials) throws GLib.Error {
                check_duplicate (client, identity.subject, identity.name, provider.get_provider_type (), peek_oauth2_based);

                var details = new VariantBuilder (new VariantType ("a{ss}"));
                details.add ("{ss}", SESSION_KEY, session.name);

                string path;
                var manager = client.get_manager ();
                yield manager.call_add_account (
                    provider.get_provider_type (),
                    identity.subject,
                    identity.name,
                    credentials,
                    details.end (),
                    null,
                    out path
                );

                if (dismissed ()) {
                    return;
                }

                var added = (Goa.Object?) client.get_object_manager ().get_object (path);
                if (added == null) {
                    throw new Goa.Error.FAILED (_("The account was not added"));
                }

                task_return_account (task, added.ref ());
            }

            private async void update (GoaOculus.Identity identity, Variant credentials) throws GLib.Error {
                var account = object.get_account ();
                if (account.identity != identity.subject) {
                    /* Forget who just signed in, or the next try would sign them in again */
                    session.delete ();
                    throw new Goa.Error.FAILED (
                        _("Was asked to log in as %s, but logged in as %s"),
                        account.presentation_identity,
                        identity.name
                    );
                }

                store_credentials (provider, object, credentials);
                try {
                    int expires_in;
                    yield account.call_ensure_credentials (null, out expires_in);
                } catch (GLib.Error e) {
                    warning ("Signed in again, but the account still fails: %s", e.message);
                }

                if (!dismissed ()) {
                    dialog_set_state (dialog, DIALOG_DONE);
                    task.return_boolean (true);
                }
            }

        }

        private delegate void Work () throws GLib.Error;

        /* The requests block, so they are made off the main loop */
        private static async void run_in_thread (Work work) throws GLib.Error {
            GLib.Error? error = null;
            GLib.SourceFunc resume = run_in_thread.callback;
            var thread = new Thread<void> ("oculus-request", () => {
                try {
                    work ();
                } catch (GLib.Error e) {
                    error = e;
                }

                Idle.add ((owned) resume);
            });
            yield;
            thread.join ();

            if (error != null) {
                throw error.copy ();
            }
        }

        /* In the daemon */

        public override bool build_object (
            Goa.ObjectSkeleton object,
            GLib.KeyFile key_file,
            string group,
            GLib.DBusConnection connection,
            bool just_added
        ) throws GLib.Error {
            try {
                object.set_data<string> (SESSION_DATA, key_file.get_string (group, SESSION_KEY));
            } catch (GLib.KeyFileError e) {
                warning ("Account %s has no %s", group, SESSION_KEY);
            }

            if (((Goa.Object) object).get_oauth2_based () != null) {
                return true;
            }

            var oauth2 = new Goa.OAuth2BasedSkeleton ();
            oauth2.client_id = CLIENT_ID;
            oauth2.client_secret = "";
            object.set_oauth2_based (oauth2);
            oauth2.handle_get_access_token.connect (on_get_access_token);
            return true;
        }

        private static GoaOculus.Broker broker_for (Goa.Object object) throws GLib.Error {
            var id = object.get_account ().id;
            var session = object.get_data<string> (SESSION_DATA)
                ?? util_lookup_keyfile_string (object, SESSION_KEY);
            if (session == null) {
                throw new Goa.Error.NOT_AUTHORIZED (_("Sign in to the account again"));
            }

            brokers_lock.lock ();
            try {
                if (brokers == null) {
                    brokers = new HashTable<string, GoaOculus.Broker> (str_hash, str_equal);
                }

                var broker = brokers[id];
                if (broker == null) {
                    broker = new GoaOculus.Broker (
                        server (),
                        new OculusKeyring (object),
                        new GoaOculus.ApprovalHelper (APPROVAL_HELPER, session)
                    );
                    brokers[id] = broker;
                }

                return broker;
            } finally {
                brokers_lock.unlock ();
            }
        }

        private static bool on_get_access_token (
            Goa.OAuth2Based oauth2,
            GLib.DBusMethodInvocation invocation
        ) {
            /* Made here, on the main loop; the rest may wait for the person for minutes */
            var caller = new GoaOculus.BusCaller (invocation.get_connection (), invocation.get_sender ());
            var object = (Goa.Object) ((GLib.DBusInterfaceSkeleton) oauth2).get_object ();
            answer_in_thread (oauth2, object, caller, invocation);
            return true;
        }

        private static void answer_in_thread (
            Goa.OAuth2Based oauth2,
            Goa.Object object,
            GoaOculus.BusCaller caller,
            GLib.DBusMethodInvocation invocation
        ) {
            /* The handler answers, so the reference the signal gave it is ours until then */
            var pending = new PendingCall (oauth2, object, caller, invocation);
            new Thread<void> ("oculus-token", pending.answer);
        }

        private class PendingCall : GLib.Object {
            private Goa.OAuth2Based oauth2;
            private Goa.Object object;
            private GoaOculus.BusCaller caller;
            private unowned GLib.DBusMethodInvocation invocation;

            public PendingCall (
                Goa.OAuth2Based oauth2,
                Goa.Object object,
                GoaOculus.BusCaller caller,
                GLib.DBusMethodInvocation invocation
            ) {
                this.oauth2 = oauth2;
                this.object = object;
                this.caller = caller;
                this.invocation = invocation;
            }

            public void answer () {
                try {
                    var broker = broker_for (object);
                    var target = caller.identify (new GoaOculus.CallerResolver ("/proc", USR_DIR));
                    var token = broker.access_token (target, caller.gone);

                    /* complete() takes a reference of its own, so the signal's is dropped after it */
                    oauth2.complete_get_access_token (invocation, token.value, token.expires_in);
                    invocation.unref ();
                } catch (GLib.Error e) {
                    invocation.return_gerror (to_goa_error (e));
                }

                /* Unsubscribing belongs to the main loop, where the signal is delivered. Not an async method: the
                 * main loop could resume and free it while this thread was still inside it. */
                var held = caller;
                Idle.add (() => {
                    held.release ();
                    return Source.REMOVE;
                });
            }
        }

        internal override bool check_credentials_sync (
            Goa.Object object,
            out int expires_in,
            GLib.Cancellable? cancellable
        ) throws GLib.Error {
            expires_in = 0;
            try {
                GoaOculus.TokenClient client;
                broker_for (object).subject_token (out client, out expires_in, cancellable);
                return true;
            } catch (GLib.Error e) {
                throw to_goa_error (e);
            }
        }

        public override void remove_account (
            Goa.Object object,
            GLib.Cancellable? cancellable,
            GLib.AsyncReadyCallback callback
        ) {
            var id = object.get_account ().id;
            brokers_lock.lock ();
            if (brokers != null) {
                brokers.remove (id);
            }

            brokers_lock.unlock ();

            var name = object.get_data<string> (SESSION_DATA);
            if (name != null) {
                try {
                    new GoaOculus.WebSession.named (name).delete ();
                } catch (GLib.Error e) {
                    warning ("%s", e.message);
                }
            }

            base.remove_account (object, cancellable, callback);
        }

        private static GLib.Error to_goa_error (GLib.Error error) {
            if (error is GoaOculus.Error.NOT_AUTHORIZED) {
                return new Goa.Error.NOT_AUTHORIZED ("%s", error.message);
            }

            if (error is Goa.Error) {
                return error.copy ();
            }

            return new Goa.Error.FAILED ("%s", error.message);
        }
    }

    /* The account's secrets in the keyring, where GOA keeps every account's */
    private class OculusKeyring : GLib.Object, GoaOculus.CredentialStore {
        private Goa.Object object;

        public OculusKeyring (Goa.Object object) {
            this.object = object;
        }

        public Variant load (Cancellable? cancellable) throws GLib.Error {
            return lookup_credentials (provider (), object, cancellable);
        }

        public void save (Variant credentials, Cancellable? cancellable) throws GLib.Error {
            store_credentials (provider (), object, credentials, cancellable);
        }

        private static Goa.Provider provider () {
            return Goa.Provider.get_for_provider_type ("oculus");
        }
    }

    [CCode (cname = "GOA_OCULUS_ISSUER")]
    private extern const string ISSUER;
    [CCode (cname = "GOA_OCULUS_CLIENT_ID")]
    private extern const string CLIENT_ID;
    [CCode (cname = "GOA_OCULUS_REDIRECT_URI")]
    private extern const string REDIRECT_URI;
    [CCode (cname = "GOA_OCULUS_USR_DIR")]
    private extern const string USR_DIR;
    [CCode (cname = "GOA_OCULUS_HELPER_PATH")]
    private extern const string APPROVAL_HELPER;

    /* What stays in C, declared as goaprovider.vala declares its own */
    [CCode (cname = "goa_provider_dialog_new_full", returns_floating_reference = false)]
    private extern unowned Gtk.Widget dialog_new_full (
        Goa.Provider provider,
        Goa.Client client,
        Gtk.Widget? parent,
        int width,
        int height
    );

    [CCode (cname = "goa_provider_dialog_push_content")]
    private extern unowned Gtk.Widget dialog_push_content (Gtk.Widget dialog, string? title, Gtk.Widget content);

    [CCode (cname = "goa_provider_dialog_set_state")]
    private extern void dialog_set_state (Gtk.Widget dialog, int state);

    [CCode (cname = "goa_provider_dialog_get_state")]
    private extern int dialog_get_state (Gtk.Widget dialog);

    [CCode (cname = "goa_provider_task_return_account")]
    private extern void task_return_account (GLib.Task task, void* object);

    [CCode (cname = "goa_provider_task_return_error")]
    private extern void task_return_error (GLib.Task task, owned GLib.Error error);

    [CCode (cname = "goa_utils_check_duplicate")]
    private extern bool check_duplicate (
        Goa.Client client,
        string identity,
        string presentation_identity,
        string provider_type,
        PeekFunc peek
    ) throws GLib.Error;

    [CCode (has_target = false)]
    private delegate void* PeekFunc (Goa.Object object);

    /* Without a new reference, which the vapi's get_oauth2_based() would take and nothing would drop */
    [CCode (cname = "goa_object_peek_oauth2_based", cheader_filename = "goa/goa.h")]
    private extern void* peek_oauth2_based (Goa.Object object);

    [CCode (cname = "goa_utils_lookup_credentials_sync")]
    private extern Variant lookup_credentials (
        Goa.Provider provider,
        Goa.Object object,
        Cancellable? cancellable
    ) throws GLib.Error;

    [CCode (cname = "goa_utils_store_credentials_for_object_sync")]
    private extern bool store_credentials (
        Goa.Provider provider,
        Goa.Object object,
        Variant credentials,
        Cancellable? cancellable = null
    ) throws GLib.Error;
}
