/*
 * Oculus Desktop accounts: a page of the server inside our own window. SPDX-License-Identifier: LGPL-2.0-or-later
 *
 * The address above it cannot be typed in: it is there to show whose page is asking for a password.
 */
namespace GoaOculus {
    internal class WebPage : Gtk.Box {
        /* The sign-in came back to the address given to the constructor, which is not loaded */
        public signal void callback_reached (string uri);

        private Gtk.Label address;
        private WebKit.WebView view;
        private string? callback_uri;

        public WebPage (WebSession session, string uri, string? callback_uri = null) {
            Object (orientation: Gtk.Orientation.VERTICAL);
            this.callback_uri = callback_uri;

            var network = new WebKit.NetworkSession (session.data_dir, session.cache_dir);
            network.get_cookie_manager ().set_persistent_storage (
                Path.build_filename (session.data_dir, "cookies.sqlite"),
                WebKit.CookiePersistentStorage.SQLITE
            );

            address = new Gtk.Label (null) {
                ellipsize = Pango.EllipsizeMode.MIDDLE,
                margin_top = 6,
                margin_bottom = 6,
                margin_start = 12,
                margin_end = 12
            };
            address.add_css_class ("dim-label");

            view = (WebKit.WebView) Object.new (typeof (WebKit.WebView), network_session: network);
            view.hexpand = true;
            view.vexpand = true;
            view.notify["uri"].connect (show_host);
            view.decide_policy.connect (on_decide_policy);

            append (address);
            append (view);
            view.load_uri (uri);
        }

        private void show_host () {
            try {
                var uri = GLib.Uri.parse (view.uri ?? "", GLib.UriFlags.NONE);
                var host = uri.get_host () ?? "";
                /* Anything but https is said out loud */
                address.label = uri.get_scheme () == "https" ? host : "%s://%s".printf (uri.get_scheme (), host);
            } catch (GLib.Error e) {
                address.label = "";
            }
        }

        private bool on_decide_policy (WebKit.PolicyDecision decision, WebKit.PolicyDecisionType type) {
            if (type != WebKit.PolicyDecisionType.NAVIGATION_ACTION
                && type != WebKit.PolicyDecisionType.NEW_WINDOW_ACTION) {
                return false;
            }

            var navigation = (WebKit.NavigationPolicyDecision) decision;
            unowned var uri = navigation.navigation_action.get_request ().get_uri ();

            if (callback_uri != null && (uri == callback_uri || uri.has_prefix (callback_uri + "?"))) {
                decision.ignore ();
                callback_reached (uri);
                return true;
            }

            /* There is one window: links that would open another stay in it */
            if (type == WebKit.PolicyDecisionType.NEW_WINDOW_ACTION) {
                view.load_uri (uri);
                decision.ignore ();
                return true;
            }

            return false;
        }
    }
}
