/*
 * The provider base class, ported from C, and the providers that subclass it. SPDX-License-Identifier: LGPL-2.0-or-later
 */
private const string[] TYPES = {
    "oculus", "google", "owncloud", "exchange", "fedora", "imap_smtp", "webdav", "kerberos", "ms_graph"
};

private delegate bool Done ();

private void run_until (Done done) {
    var deadline = get_monotonic_time () + 20 * TimeSpan.SECOND;
    while (!done ()) {
        assert_true (get_monotonic_time () < deadline);
        MainContext.default ().iteration (false);
    }
}

private List<Goa.Provider> all_providers () {
    AsyncResult? result = null;
    Goa.Provider.get_all ((source, res) => result = res);
    run_until (() => result != null);

    List<Goa.Provider> providers;
    try {
        Goa.Provider.get_all_finish (out providers, result);
    } catch (Error e) {
        assert_no_error (e);
    }

    return (owned) providers;
}

private void test_get_all () {
    var providers = all_providers ();
    assert_cmpuint (providers.length (), CompareOperator.EQ, TYPES.length);
    /* Oculus Desktop comes first. A provider's parent type registers before it, so the rest of the order is not
     * that of TYPES. */
    assert_cmpstr (providers.data.get_provider_type (), CompareOperator.EQ, "oculus");
    foreach (var provider in providers) {
        assert_true (provider.get_provider_type () in TYPES);
    }

    for (int i = 0; i < TYPES.length; i++) {
        var provider = Goa.Provider.get_for_provider_type (TYPES[i]);
        assert_cmpstr (
            Goa.Provider.get_for_provider_type (TYPES[i]).get_provider_type (),
            CompareOperator.EQ,
            TYPES[i]
        );
        assert_cmpstr (provider.get_provider_name (null), CompareOperator.NE, "");
        assert_nonnull (provider.get_provider_icon (null));
        assert_true (provider.get_provider_group () != Goa.ProviderGroup.INVALID);
        provider.get_provider_features ();
        provider.get_credentials_generation ();
        assert_null (provider.preseed_data);
        provider.preseed_data = null;
    }

    assert_null (Goa.Provider.get_for_provider_type ("no such provider"));
    assert_nonnull (Goa.provider_get_provider_features_infos ());
    Goa.provider_ensure_builtins_loaded ();
}

private void test_oculus () {
    var provider = Goa.Provider.get_for_provider_type ("oculus");
    assert_cmpstr (provider.get_provider_name (null), CompareOperator.EQ, "Oculus Desktop");
    assert_true (provider.get_provider_group () == Goa.ProviderGroup.BRANDED);
    assert_true (provider.get_provider_features () == Goa.ProviderFeatures.BRANDED);
    var icon = (ThemedIcon) provider.get_provider_icon (null);
    assert_cmpstr (icon.names[0], CompareOperator.EQ, "goa-account-oculus");
}

private Goa.ObjectSkeleton an_object (bool disabled) {
    var object = new Goa.ObjectSkeleton ("/org/gnome/OnlineAccounts/Accounts/account_1");
    var account = new Goa.AccountSkeleton ();
    account.id = "account_1";
    account.presentation_identity = "person@example.com";
    account.identity = "person";
    account.provider_name = "Oculus Desktop";
    account.mail_disabled = disabled;
    account.calendar_disabled = disabled;
    account.contacts_disabled = disabled;
    account.files_disabled = disabled;
    object.set_account (account);
    return object;
}

/* An account with everything switched off is not checked; the check itself is the provider's */
private void test_ensure_credentials () {
    var provider = Goa.Provider.get_for_provider_type ("google");
    AsyncResult? result = null;
    provider.ensure_credentials (an_object (true), null, (source, res) => result = res);
    run_until (() => result != null);
    try {
        int expires_in;
        provider.ensure_credentials_finish (out expires_in, result);
        assert_not_reached ();
    } catch (Error e) {
        assert_true (e is Goa.Error.NOT_SUPPORTED);
    }
}

private void test_remove_account () {
    var provider = Goa.Provider.get_for_provider_type ("webdav");
    AsyncResult? result = null;
    provider.remove_account (an_object (false), null, (source, res) => result = res);
    run_until (() => result != null);
    try {
        assert_true (provider.remove_account_finish (result));
    } catch (Error e) {
        assert_no_error (e);
    }
}

private void write_accounts (string contents) {
    var dir = Path.build_filename (Environment.get_user_config_dir (), "goa-1.0");
    DirUtils.create_with_parents (dir, 0700);
    try {
        FileUtils.set_contents (Path.build_filename (dir, "accounts.conf"), contents);
    } catch (Error e) {
        assert_no_error (e);
    }
}

private void test_keyfile () {
    var object = an_object (false);
    /* No file yet */
    Test.expect_message ("GoaBackend", LogLevelFlags.LEVEL_WARNING, "*Error loading keyfile*");
    assert_null (Goa.util_lookup_keyfile_string (object, "Name"));
    Test.assert_expected_messages ();

    write_accounts ("[Account account_1]\nName=someone\nFlag=true\n");
    assert_cmpstr (Goa.util_lookup_keyfile_string (object, "Name"), CompareOperator.EQ, "someone");
    assert_null (Goa.util_lookup_keyfile_string (object, "Missing"));
    assert_true (Goa.util_lookup_keyfile_boolean (object, "Flag"));
    assert_false (Goa.util_lookup_keyfile_boolean (object, "Missing"));

    /* Switching a feature off is written down */
    var account = object.get_account ();
    account.notify["mail-disabled"].connect (() => {});
    account.mail_disabled = true;
    Goa.util_account_notify_property_cb (
        (Object) account,
        ((Object) account).get_class ().find_property ("mail-disabled"),
        (void*) "MailEnabled"
    );
    var file = new KeyFile ();
    try {
        file.load_from_file (
            Path.build_filename (Environment.get_user_config_dir (), "goa-1.0", "accounts.conf"),
            KeyFileFlags.NONE
        );
        assert_false (file.get_boolean ("Account account_1", "MailEnabled"));
    } catch (Error e) {
        assert_no_error (e);
    }
}

private void test_feature_is_enabled () {
    var conf = new KeyFile ();
    conf.set_boolean ("google", "mail", false);
    conf.set_boolean ("all", "calendar", false);
    assert_false (Goa.util_provider_feature_is_enabled (conf, "google", Goa.ProviderFeatures.MAIL));
    assert_false (Goa.util_provider_feature_is_enabled (conf, "google", Goa.ProviderFeatures.CALENDAR));
    assert_true (Goa.util_provider_feature_is_enabled (null, "google", Goa.ProviderFeatures.MAIL));
    Goa.ProviderFeatures[] others = {
        Goa.ProviderFeatures.CONTACTS, Goa.ProviderFeatures.CHAT, Goa.ProviderFeatures.DOCUMENTS,
        Goa.ProviderFeatures.PHOTOS, Goa.ProviderFeatures.FILES, Goa.ProviderFeatures.TICKETING,
        Goa.ProviderFeatures.READ_LATER, Goa.ProviderFeatures.PRINTERS, Goa.ProviderFeatures.MAPS,
        Goa.ProviderFeatures.MUSIC, Goa.ProviderFeatures.TODO
    };
    foreach (var feature in others) {
        assert_true (Goa.util_provider_feature_is_enabled (conf, "google", feature));
    }
}

/* goa.conf is read once per process for which providers there are, so each case is its own */
private void test_goa_conf () {
    if (Test.subprocess ()) {
        var path = Path.build_filename (Environment.get_user_config_dir (), "test-goa.conf");
        DirUtils.create_with_parents (Environment.get_user_config_dir (), 0700);
        try {
            FileUtils.set_contents (path, "[providers]\nenable=google;oculus\n[google]\nmail=false\n");
        } catch (Error e) {
            assert_no_error (e);
        }

        Environment.set_variable ("GOA_CONF_FILENAME_FOR_TESTS", path, true);
        var providers = all_providers ();
        assert_cmpuint (providers.length (), CompareOperator.EQ, 2);
        var google = Goa.Provider.get_for_provider_type ("google");
        assert_false (Goa.ProviderFeatures.MAIL in google.get_provider_features ());
        return;
    }

    Test.trap_subprocess (null, 0, TestSubprocessFlags.DEFAULT);
    Test.trap_assert_passed ();
}

/* The dialog of an account, shown and dismissed */
private void test_show_account () {
    if (!Gtk.init_check ()) {
        Test.skip ("No display");
        return;
    }

    Adw.init ();
    Goa.Client client;
    try {
        client = new Goa.Client.sync ();
    } catch (Error e) {
        /* No daemon on this bus: the dialog only needs a client object */
        Test.skip (e.message);
        return;
    }

    var window = new Adw.Window ();
    window.present ();
    var provider = Goa.Provider.get_for_provider_type ("oculus");
    var object = an_object (false);
    AsyncResult? result = null;
    provider.show_account (client, object, window, null, (source, res) => result = res);
    /* Closed as a person closes it: closing it through a cancellable deadlocks in goaproviderdialog.c */
    Timeout.add (500, () => {
        window.visible_dialog.force_close ();
        return Source.REMOVE;
    });
    run_until (() => result != null);
    try {
        provider.show_account_finish (result);
    } catch (Error e) {
        assert_true (e is Goa.Error.DIALOG_DISMISSED);
    }

    window.destroy ();
}

/* Kept to the end: taking it down would wait for every connection to be dropped */
private TestDBus bus;

public static int main (string[] args) {
    OwnDirs.use_own_dirs ();
    Test.init (ref args);

    /* A bus of the test's own, however it is run. up() takes the display away, which the dialog test needs. */
    var display = Environment.get_variable ("DISPLAY");
    var xauthority = Environment.get_variable ("XAUTHORITY");
    bus = new TestDBus (TestDBusFlags.NONE);
    bus.up ();
    if (display != null) {
        Environment.set_variable ("DISPLAY", display, true);
    }
    if (xauthority != null) {
        Environment.set_variable ("XAUTHORITY", xauthority, true);
    }

    Test.add_func ("/providers/get-all", test_get_all);
    Test.add_func ("/providers/oculus", test_oculus);
    Test.add_func ("/providers/ensure-credentials", test_ensure_credentials);
    Test.add_func ("/providers/remove-account", test_remove_account);
    Test.add_func ("/providers/keyfile", test_keyfile);
    Test.add_func ("/providers/feature-is-enabled", test_feature_is_enabled);
    Test.add_func ("/providers/goa-conf", test_goa_conf);
    Test.add_func ("/providers/show-account", test_show_account);
    var status = Test.run ();

    bus.stop ();
    return status;
}
