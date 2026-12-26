/*
 * Copyright © 2011 – 2019 Red Hat, Inc.
 * Copyright © 2026 Oculus Desktop
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General
 * Public License along with this library; if not, see <http://www.gnu.org/licenses/>.
 */

/*
 * The port of goaprovider.c. goaprovider.h and goaprovider-priv.h still declare this class to the providers
 * written in C, so what they declare has to stay as it is:
 *
 * - The virtual methods are the slots of GoaProviderClass, in that order. The ones that are asynchronous take a
 *   callback: Vala's `async` would put each _finish slot next to its method.
 * - The class has no fields. The C providers embed only a GObject in their instance structs.
 */
namespace Goa {
    public const string PROVIDER_EXTENSION_POINT_NAME = "goa-backend-provider";

    /* GoaProviderFeaturesInfo of goaprovider-priv.h */
    [CCode (cname = "GoaProviderFeaturesInfo", has_type_id = false)]
    public struct ProviderFeaturesInfo {
        public ProviderFeatures feature;
        public unowned string? property;
        public unowned string? blurb;
    }

    /* The order in which the features are listed is important because it affects the order in which they are
     * displayed in the show_account() UI. */
    private const ProviderFeaturesInfo[] FEATURES_INFO = {
        { ProviderFeatures.MAIL, "mail-disabled", N_("_Mail") },
        { ProviderFeatures.CALENDAR, "calendar-disabled", N_("Cale_ndar") },
        { ProviderFeatures.CONTACTS, "contacts-disabled", N_("_Contacts") },
        { ProviderFeatures.CHAT, "chat-disabled", N_("C_hat") },
        { ProviderFeatures.DOCUMENTS, "documents-disabled", N_("_Documents") },
        { ProviderFeatures.MUSIC, "music-disabled", N_("M_usic") },
        { ProviderFeatures.PHOTOS, "photos-disabled", N_("_Photos") },
        { ProviderFeatures.FILES, "files-disabled", N_("_Files") },
        { ProviderFeatures.TICKETING, "ticketing-disabled", N_("Network _Resources") },
        { ProviderFeatures.READ_LATER, "read-later-disabled", N_("_Read Later") },
        { ProviderFeatures.PRINTERS, "printers-disabled", N_("Prin_ters") },
        { ProviderFeatures.MAPS, "maps-disabled", N_("_Maps") },
        { ProviderFeatures.TODO, "todo-disabled", N_("T_o Do") },
        { ProviderFeatures.INVALID, null, null }
    };

    /* The base type for all providers */
    public abstract class Provider : GLib.Object {
        /* Only their addresses matter: they tell one finish function's tasks from another's */
        private static int ensure_credentials_tag;
        private static int get_all_tag;
        private static int remove_account_tag;
        private static size_t builtins_loaded;

        /* Deprecated: does nothing */
        public GLib.Variant? preseed_data {
            get { return null; }
            set {}
        }

        /* Brings up the user interface that creates an account; add_account_finish() has the result */
        public abstract void add_account (
            Goa.Client client,
            Gtk.Widget? parent,
            GLib.Cancellable? cancellable,
            GLib.AsyncReadyCallback callback
        );

        /* Brings up the user interface that signs in to an account again */
        public abstract void refresh_account (
            Goa.Client client,
            Goa.Object object,
            Gtk.Widget? parent,
            GLib.Cancellable? cancellable,
            GLib.AsyncReadyCallback callback
        );

        /* What the provider offers, before goa.conf takes some away: see get_provider_features() */
        [CCode (vfunc_name = "get_provider_features")]
        internal abstract ProviderFeatures list_provider_features ();

        public abstract ProviderGroup get_provider_group ();

        /* A name for the account that is suitable for display */
        public abstract string get_provider_name (Goa.Object? object);

        public abstract unowned string get_provider_type ();

        /* Adds the provider's interfaces to an account object, from its configuration. May be called again. */
        public virtual bool build_object (
            Goa.ObjectSkeleton object,
            GLib.KeyFile key_file,
            string group,
            GLib.DBusConnection connection,
            bool just_added
        ) throws GLib.Error {
            return true;
        }

        /* Checks the credentials, for ensure_credentials_sync() */
        [CCode (vfunc_name = "ensure_credentials_sync")]
        internal virtual bool check_credentials_sync (
            Goa.Object object,
            out int expires_in,
            GLib.Cancellable? cancellable
        ) throws GLib.Error {
            expires_in = 0;
            throw new Goa.Error.NOT_SUPPORTED (
                _("ensure_credentials_sync is not implemented on type %s"),
                this.get_type ().name ()
            );
        }

        /* Bumped when stored credentials are no longer good, for example after asking for another scope */
        public virtual uint get_credentials_generation () {
            return 0;
        }

        public virtual GLib.Icon get_provider_icon (Goa.Object? object) {
            return new GLib.ThemedIcon.with_default_fallbacks ("goa-account-%s".printf (get_provider_type ()));
        }

        public virtual Goa.Object add_account_finish (GLib.AsyncResult result) throws GLib.Error {
            return (Goa.Object) ((GLib.Task) result).propagate_pointer ();
        }

        public virtual bool refresh_account_finish (GLib.AsyncResult result) throws GLib.Error {
            return ((GLib.Task) result).propagate_boolean ();
        }

        public virtual void remove_account (
            Goa.Object object,
            GLib.Cancellable? cancellable,
            GLib.AsyncReadyCallback callback
        ) {
            var task = new GLib.Task (this, cancellable, callback);
            task.set_source_tag (&remove_account_tag);
            task.return_boolean (true);
        }

        public virtual bool remove_account_finish (GLib.AsyncResult res) throws GLib.Error {
            var task = (GLib.Task) res;
            return_val_if_fail (task.get_source_tag () == &remove_account_tag, false);
            return task.propagate_boolean ();
        }

        /* Shows the dialog of an existing account: a branded header and a switch per feature */
        public virtual void show_account (
            Goa.Client client,
            Goa.Object object,
            Gtk.Widget? parent,
            GLib.Cancellable? cancellable,
            GLib.AsyncReadyCallback callback
        ) {
            var dialog = dialog_new (this, client, parent);
            dialog_push_account (dialog, object, null);

            var task = new GLib.Task (this, cancellable, callback);
            task.set_check_cancellable (false);
            task_run_in_dialog (task, dialog);
        }

        public virtual bool show_account_finish (GLib.AsyncResult result) throws GLib.Error {
            return ((GLib.Task) result).propagate_boolean ();
        }

        /* The features the provider offers on this system */
        public ProviderFeatures get_provider_features () {
            var features = list_provider_features ();
            var goa_conf = util_open_goa_conf ();
            if (goa_conf == null) {
                return features;
            }

            for (int i = 0; FEATURES_INFO[i].property != null; i++) {
                var feature = FEATURES_INFO[i].feature;
                if ((features & feature) != 0
                    && !util_provider_feature_is_enabled (goa_conf, get_provider_type (), feature)) {
                    features = features & ~feature;
                }
            }

            return features;
        }

        /* Checks the credentials of an account, blocking until there is an answer */
        public bool ensure_credentials_sync (
            Goa.Object object,
            out int expires_in,
            GLib.Cancellable? cancellable
        ) throws GLib.Error {
            expires_in = 0;
            var account = object.get_account ();
            return_val_if_fail (account != null, false);

            /* A provider with nothing to switch off cannot be switched off */
            var offered = list_provider_features ();
            bool switchable = false;
            for (int i = 0; FEATURES_INFO[i].property != null; i++) {
                switchable = switchable || (offered & FEATURES_INFO[i].feature) != 0;
            }

            var features = get_provider_features ();
            bool disabled = switchable;
            for (int i = 0; FEATURES_INFO[i].property != null; i++) {
                if ((features & FEATURES_INFO[i].feature) != 0) {
                    bool feature_disabled = false;
                    ((GLib.Object) account).get (FEATURES_INFO[i].property, out feature_disabled);
                    disabled = disabled && feature_disabled;
                    if (!disabled) {
                        break;
                    }
                }
            }

            if (disabled) {
                throw new Goa.Error.NOT_SUPPORTED (_("Account is disabled"));
            }

            return check_credentials_sync (object, out expires_in, cancellable);
        }

        public void ensure_credentials (
            Goa.Object object,
            GLib.Cancellable? cancellable,
            GLib.AsyncReadyCallback callback
        ) {
            var task = new GLib.Task (this, cancellable, callback);
            task.set_source_tag (&ensure_credentials_tag);
            task.set_data<Goa.Object> ("goa-object", object);
            task.run_in_thread (ensure_credentials_in_thread);
        }

        public bool ensure_credentials_finish (out int expires_in, GLib.AsyncResult res) throws GLib.Error {
            expires_in = 0;
            var task = (GLib.Task) res;
            return_val_if_fail (task.get_source_tag () == &ensure_credentials_tag, false);

            var ret = task.propagate_boolean ();
            expires_in = task.get_data<int> ("goa-expires-in");
            return ret;
        }

        /* Looks up the provider of a type, loading the built-in ones first */
        public static Goa.Provider? get_for_provider_type (string provider_type) {
            load_builtins_once ();

            unowned var extension_point = GLib.IOExtensionPoint.lookup (PROVIDER_EXTENSION_POINT_NAME);
            unowned var extension = extension_point.get_extension_by_name (provider_type);
            if (extension == null) {
                return null;
            }

            return (Goa.Provider) GLib.Object.new (extension.get_type ());
        }

        /* Every available provider; get_all_finish() has the list */
        public static void get_all (GLib.AsyncReadyCallback callback) {
            load_builtins_once ();

            var task = new GLib.Task (null, null, callback);
            task.set_source_tag (&get_all_tag);

            unowned var extension_point = GLib.IOExtensionPoint.lookup (PROVIDER_EXTENSION_POINT_NAME);
            var providers = new GLib.List<Goa.Provider> ();
            /* The extensions are listed in the reverse order of the built-ins, so each goes in front */
            foreach (unowned var extension in extension_point.get_extensions ()) {
                providers.prepend ((Goa.Provider) GLib.Object.new (extension.get_type ()));
            }

            void* head = (owned) providers;
            task.return_pointer (head, free_providers);
        }

        public static bool get_all_finish (
            out GLib.List<Goa.Provider> providers,
            GLib.AsyncResult result
        ) throws GLib.Error {
            providers = new GLib.List<Goa.Provider> ();
            var task = (GLib.Task) result;
            return_val_if_fail (task.get_source_tag () == &get_all_tag, false);

            providers = propagate_providers (task);
            return true;
        }

        public static void ensure_extension_points_registered () {
            if (GLib.IOExtensionPoint.lookup (PROVIDER_EXTENSION_POINT_NAME) == null) {
                unowned var extension_point = GLib.IOExtensionPoint.register (PROVIDER_EXTENSION_POINT_NAME);
                extension_point.set_required_type (typeof (Goa.Provider));
            }
        }

            private static void free_providers (void* data) {
            list_free_full (data, GLib.Object.unref);
        }

        private static void ensure_credentials_in_thread (
            GLib.Task task,
            GLib.Object? source,
            void* task_data,
            GLib.Cancellable? cancellable
        ) {
            unowned var provider = (Goa.Provider) source;
            var object = task.get_data<Goa.Object> ("goa-object");

            try {
                int expires_in;
                var ret = provider.ensure_credentials_sync (object, out expires_in, cancellable);
                task.set_data<int> ("goa-expires-in", expires_in);
                task.return_boolean (ret);
            } catch (GLib.Error e) {
                task.return_error ((owned) e);
            }
        }

        internal static void load_builtins_once () {
            ensure_extension_points_registered ();

            if (GLib.Once.init_enter (&builtins_loaded)) {
                load_builtins ();
                GLib.Once.init_leave (&builtins_loaded, 1);
            }
        }


        [CCode (has_target = false)]
        private delegate GLib.Type TypeGetter ();

        private static GLib.Type oculus_provider_get_type () {
            return typeof (Goa.OculusProvider);
        }

        /* A provider written in C joins the extension point when its type is registered, so the function that
         * does that is only called for one that is wanted */
        private static void load_provider (
            string name,
            TypeGetter get_provider_type,
            string[]? enabled,
            string[]? disabled
        ) {
            /* Everything is enabled unless goa.conf says otherwise */
            bool wanted = disabled != null
                ? !(name in disabled)
                : enabled == null || "all" in enabled || name in enabled;
            if (wanted) {
                get_provider_type ().class_ref ();
            }
        }

        /* The names of a goa.conf list, or null when it has none */
        private static string[]? provider_names (GLib.KeyFile goa_conf, string key) {
            try {
                var names = goa_conf.get_string_list ("providers", key);
                return names.length > 0 ? names : null;
            } catch (GLib.KeyFileError e) {
                return null;
            }
        }

        /* The order in which the providers' types are created is important because it affects the order in which
         * they are returned by get_all(). */
        private static void load_builtins () {
            string[]? enabled = null;
            string[]? disabled = null;

            var goa_conf = util_open_goa_conf ();
            if (goa_conf != null) {
                enabled = provider_names (goa_conf, "enable");
                disabled = provider_names (goa_conf, "disable");
            }

#if GOA_OCULUS
            load_provider ("oculus", oculus_provider_get_type, enabled, disabled);
#endif
#if GOA_GOOGLE
            load_provider ("google", google_provider_get_type, enabled, disabled);
#endif
#if GOA_OWNCLOUD
            load_provider ("owncloud", owncloud_provider_get_type, enabled, disabled);
#endif
#if GOA_EXCHANGE
            load_provider ("exchange", exchange_provider_get_type, enabled, disabled);
#endif
#if GOA_FEDORA
            load_provider ("fedora", fedora_provider_get_type, enabled, disabled);
#endif
#if GOA_IMAP_SMTP
            load_provider ("imap_smtp", imap_smtp_provider_get_type, enabled, disabled);
#endif
#if GOA_WEBDAV
            load_provider ("webdav", webdav_provider_get_type, enabled, disabled);
#endif
#if GOA_KERBEROS
            load_provider ("kerberos", kerberos_provider_get_type, enabled, disabled);
#endif
#if GOA_MS_GRAPH
            load_provider ("ms_graph", ms_graph_provider_get_type, enabled, disabled);
#endif
        }

        internal static unowned string? feature_alias (ProviderFeatures feature) {
            switch (feature) {
                case ProviderFeatures.MAIL:
                    return "mail";
                case ProviderFeatures.CALENDAR:
                    return "calendar";
                case ProviderFeatures.CONTACTS:
                    return "contacts";
                case ProviderFeatures.CHAT:
                    return "chat";
                case ProviderFeatures.DOCUMENTS:
                    return "documents";
                case ProviderFeatures.PHOTOS:
                    return "photos";
                case ProviderFeatures.FILES:
                    return "files";
                case ProviderFeatures.TICKETING:
                    return "ticketing";
                case ProviderFeatures.READ_LATER:
                    return "read-later";
                case ProviderFeatures.PRINTERS:
                    return "printers";
                case ProviderFeatures.MAPS:
                    return "maps";
                case ProviderFeatures.MUSIC:
                    return "music";
                case ProviderFeatures.TODO:
                    return "todo";
                default:
                    return null;
            }
        }

        /* The account's group of accounts.conf, with the file loaded into key_file */
        internal static string load_account (Goa.Object object, GLib.KeyFile key_file) {
            var path = GLib.Path.build_filename (GLib.Environment.get_user_config_dir (), "goa-1.0", "accounts.conf");
            try {
                key_file.load_from_file (path, GLib.KeyFileFlags.NONE);
            } catch (GLib.Error e) {
                warning ("Error loading keyfile %s: %s", path, e.message);
            }

            var account = object.get_account ();
            return "Account %s".printf (account.id);
        }
    }

    public void provider_ensure_builtins_loaded () {
        Goa.Provider.load_builtins_once ();
    }

    public unowned ProviderFeaturesInfo* provider_get_provider_features_infos () {
        return (ProviderFeaturesInfo*) FEATURES_INFO;
    }

    /* goa.conf of the system, or null when it cannot be read */
    public GLib.KeyFile? util_open_goa_conf () {
        var goa_conf = new GLib.KeyFile ();
        var filename = GLib.Environment.get_variable ("GOA_CONF_FILENAME_FOR_TESTS") ?? CONF_FILENAME;
        try {
            goa_conf.load_from_file (filename, GLib.KeyFileFlags.NONE);
        } catch (GLib.Error e) {
            debug ("Failed to load '%s': %s", filename, e.message);
            return null;
        }

        return goa_conf;
    }

    /* Whether goa.conf lets the provider use the feature: its own group first, then [all] */
    public bool util_provider_feature_is_enabled (
        GLib.KeyFile? goa_conf,
        string provider_type,
        ProviderFeatures feature
    ) {
        if (goa_conf == null) {
            return true;
        }

        unowned var alias = Goa.Provider.feature_alias (feature);
        return_val_if_fail (alias != null, true);

        try {
            return goa_conf.get_boolean (provider_type, alias);
        } catch (GLib.KeyFileError e) {
            try {
                return goa_conf.get_boolean ("all", alias);
            } catch (GLib.KeyFileError e2) {
                return true;
            }
        }
    }

    public string? util_lookup_keyfile_string (Goa.Object object, string key) {
        var key_file = new GLib.KeyFile ();
        var group = Goa.Provider.load_account (object, key_file);
        try {
            return key_file.get_string (group, key);
        } catch (GLib.KeyFileError e) {
            /* Not fatal: think of upgrades */
            debug ("Error getting value for key %s in group '%s': %s", key, group, e.message);
            return null;
        }
    }

    public bool util_lookup_keyfile_boolean (Goa.Object object, string key) {
        var key_file = new GLib.KeyFile ();
        var group = Goa.Provider.load_account (object, key_file);
        try {
            return key_file.get_boolean (group, key);
        } catch (GLib.KeyFileError e) {
            debug ("Error getting boolean value for key %s in group '%s': %s", key, group, e.message);
            return false;
        }
    }

    /* Keeps an account's "…Enabled" key up to date with its "…-disabled" property */
    public void util_account_notify_property_cb (GLib.Object object, GLib.ParamSpec pspec, void* user_data) {
        return_if_fail (object is Goa.Account);

        bool value = false;
        object.get (pspec.name, out value);
        keyfile_set_boolean ((Goa.Account) object, (string) user_data, !value);
    }

    [CCode (cname = "g_list_free_full", cheader_filename = "glib.h")]
    private extern void list_free_full (void* list, GLib.DestroyNotify free_func);

    [CCode (cname = "g_task_propagate_pointer", cheader_filename = "gio/gio.h")]
    private extern GLib.List<Goa.Provider> propagate_providers (GLib.Task task) throws GLib.Error;

    /* What stays in C. Declared here rather than through goaprovider.h's users, which would declare this class
     * a second time. */
    [CCode (cname = "GOA_CONF_FILENAME")]
    private extern const string CONF_FILENAME;

    [CCode (cname = "goa_utils_keyfile_set_boolean")]
    private extern void keyfile_set_boolean (Goa.Account account, string key, bool value);

    [CCode (cname = "goa_provider_dialog_new", returns_floating_reference = false)]
    internal extern unowned Gtk.Widget dialog_new (Goa.Provider provider, Goa.Client client, Gtk.Widget? parent);

    [CCode (cname = "goa_provider_dialog_push_account")]
    private extern void dialog_push_account (Gtk.Widget dialog, Goa.Object object, Gtk.Widget? content);

    [CCode (cname = "goa_provider_task_run_in_dialog")]
    internal extern void task_run_in_dialog (GLib.Task task, Gtk.Widget dialog);

#if GOA_GOOGLE
    [CCode (cname = "goa_google_provider_get_type")]
    private extern GLib.Type google_provider_get_type ();
#endif
#if GOA_OWNCLOUD
    [CCode (cname = "goa_owncloud_provider_get_type")]
    private extern GLib.Type owncloud_provider_get_type ();
#endif
#if GOA_EXCHANGE
    [CCode (cname = "goa_exchange_provider_get_type")]
    private extern GLib.Type exchange_provider_get_type ();
#endif
#if GOA_FEDORA
    [CCode (cname = "goa_fedora_provider_get_type")]
    private extern GLib.Type fedora_provider_get_type ();
#endif
#if GOA_IMAP_SMTP
    [CCode (cname = "goa_imap_smtp_provider_get_type")]
    private extern GLib.Type imap_smtp_provider_get_type ();
#endif
#if GOA_WEBDAV
    [CCode (cname = "goa_webdav_provider_get_type")]
    private extern GLib.Type webdav_provider_get_type ();
#endif
#if GOA_KERBEROS
    [CCode (cname = "goa_kerberos_provider_get_type")]
    private extern GLib.Type kerberos_provider_get_type ();
#endif
#if GOA_MS_GRAPH
    [CCode (cname = "goa_ms_graph_provider_get_type")]
    private extern GLib.Type ms_graph_provider_get_type ();
#endif
}
