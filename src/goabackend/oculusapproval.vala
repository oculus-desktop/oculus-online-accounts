/*
 * goa-oculus-approval SESSION URI: where the person allows an app to use their Oculus Desktop account.
 * SPDX-License-Identifier: LGPL-2.0-or-later
 *
 * The daemon starts it and ends it. Closing the window first refuses the app.
 */
namespace GoaOculus {
    [CCode (cname = "GOA_OCULUS_ISSUER")]
    private extern const string ISSUER;

    private class ApprovalApplication : Adw.Application {
        private WebSession session;
        private string uri;

        public ApprovalApplication (WebSession session, string uri) {
            Object (
                application_id: "org.gnome.OnlineAccounts.OculusApproval",
                flags: ApplicationFlags.NON_UNIQUE
            );
            this.session = session;
            this.uri = uri;
        }

        private bool on_terminate () {
            quit ();
            return Source.REMOVE;
        }

        public override void activate () {
            var toolbar = new Adw.ToolbarView ();
            toolbar.add_top_bar (new Adw.HeaderBar ());
            toolbar.content = new WebPage (session, uri);

            var window = new Adw.ApplicationWindow (this) {
                title = _("Oculus Desktop"),
                icon_name = "goa-account-oculus",
                default_width = 480,
                default_height = 720,
                content = toolbar
            };
            window.present ();
            /* The daemon ends the window with SIGTERM */
            Unix.signal_add (Posix.Signal.TERM, on_terminate);
        }
    }

    public static int main (string[] args) {
        Intl.setlocale (LocaleCategory.ALL, "");

        /* Only the server's own pages are shown with the account's session */
        if (args.length != 3 || !args[2].has_prefix (ISSUER + "/")) {
            printerr ("Usage: %s SESSION URI\n", args[0]);
            return 2;
        }

        try {
            return new ApprovalApplication (new WebSession.named (args[1]), args[2]).run ();
        } catch (GLib.Error e) {
            printerr ("%s\n", e.message);
            return 1;
        }
    }
}
