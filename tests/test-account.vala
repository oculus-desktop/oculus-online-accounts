/*
 * An Oculus Desktop account from end to end: the real daemon and keyring, the real sign-in and approval windows,
 * and a mock authorization server. SPDX-License-Identifier: LGPL-2.0-or-later
 *
 * Only for a build with -Doculus_test_server=true: it signs in to 127.0.0.1:47213 and takes the programs in
 * this folder for programs of the system.
 */
private delegate bool Done ();

private Mock.MockServer mock;
private Goa.Client client;
private Adw.Window window;
/* Kept to the end: finalizing it waits for every reference to the connections to have gone */
private TestDBus bus;

private void run_until (Done done) {
    var deadline = get_monotonic_time () + 60 * TimeSpan.SECOND;
    var context = MainContext.default ();
    var tick = Timeout.add (50, () => Source.CONTINUE);
    while (!done ()) {
        assert_true (get_monotonic_time () < deadline);
        context.iteration (true);
    }

    Source.remove (tick);
}

private void wait (int milliseconds) {
    var until = get_monotonic_time () + milliseconds * TimeSpan.MILLISECOND;
    run_until (() => get_monotonic_time () >= until);
}

private Goa.Provider provider () {
    return Goa.Provider.get_for_provider_type ("oculus");
}

private uint accounts () {
    return client.get_accounts ().length ();
}

private Goa.Object add_account () throws Error {
    AsyncResult? result = null;
    provider ().add_account (client, window, null, (source, res) => result = res);
    run_until (() => result != null);
    return provider ().add_account_finish (result);
}

private void sign_in_again (Goa.Object object) throws Error {
    AsyncResult? result = null;
    provider ().refresh_account (client, object, window, null, (source, res) => result = res);
    run_until (() => result != null);
    provider ().refresh_account_finish (result);
}

private string get_token (Goa.Object object, out int expires_in) throws Error {
    var oauth2 = object.get_oauth2_based ();
    ((DBusProxy) oauth2).g_default_timeout = 60000;
    AsyncResult? result = null;
    oauth2.call_get_access_token.begin (null, (source, res) => result = res);
    run_until (() => result != null);
    string token;
    oauth2.call_get_access_token.end (result, out token, out expires_in);
    return token;
}

private void ensure_credentials (Goa.Object object) throws Error {
    var account = object.get_account ();
    AsyncResult? result = null;
    account.call_ensure_credentials.begin (null, (source, res) => result = res);
    run_until (() => result != null);
    int expires_in;
    account.call_ensure_credentials.end (result, out expires_in);
}

private void declare_this_program (string self, string? client_id) {
    var dir = Path.build_filename (Path.get_dirname (self), "share", "applications");
    var path = Path.build_filename (dir, "test-account.desktop");
    if (client_id == null) {
        FileUtils.remove (path);
        return;
    }

    DirUtils.create_with_parents (dir, 0700);
    try {
        FileUtils.set_contents (
            path,
            "[Desktop Entry]\nType=Application\nName=Test\nExec=%s\nX-Oculus-ClientId=%s\n".printf (self, client_id)
        );
    } catch (Error e) {
        assert_no_error (e);
    }
}

private string sessions_dir () {
    return Path.build_filename (Environment.get_user_data_dir (), "goa-oculus");
}

private uint sessions () {
    uint count = 0;
    try {
        var dir = Dir.open (sessions_dir ());
        while (dir.read_name () != null) {
            count++;
        }
    } catch (FileError e) {
        /* None yet */
    }

    return count;
}

private void test_account () {
    string self;
    try {
        self = FileUtils.read_link ("/proc/self/exe");
    } catch (FileError e) {
        error ("%s", e.message);
    }

    declare_this_program (self, null);
    try {
        /* Closing the dialog before signing in leaves nothing behind */
        mock.send_refresh_token = false;
        AsyncResult? result = null;
        provider ().add_account (client, window, null, (source, res) => result = res);
        run_until (() => result != null);
        try {
            provider ().add_account_finish (result);
            assert_not_reached ();
        } catch (Error e) {
            assert_true (e is Goa.Error.FAILED);
        }

        assert_cmpuint (accounts (), CompareOperator.EQ, 0);
        mock.send_refresh_token = true;

        /* Sign in */
        var object = add_account ();
        var account = object.get_account ();
        assert_cmpstr (account.provider_type, CompareOperator.EQ, "oculus");
        assert_cmpstr (account.identity, CompareOperator.EQ, "person-1");
        assert_cmpstr (account.presentation_identity, CompareOperator.EQ, "person-1@example.com");
        assert_null (object.get_mail ());
        assert_cmpstr (object.get_oauth2_based ().client_id, CompareOperator.EQ, Mock.CLIENT_ID);

        try {
            add_account ();
            assert_not_reached ();
        } catch (Error e) {
            assert_true (e is Goa.Error.ACCOUNT_EXISTS);
        }

        ensure_credentials (object);

        /* A program the system says nothing about gets nothing */
        int expires_in;
        try {
            get_token (object, out expires_in);
            assert_not_reached ();
        } catch (Error e) {
            assert_true (e is Goa.Error.NOT_AUTHORIZED);
        }

        /* Declared, it is asked about, in a window the mock server takes as the person allowing it */
        declare_this_program (self, "test-client");
        mock.approve_on_delegate = true;
        var token = get_token (object, out expires_in);
        assert_cmpstr (token, CompareOperator.EQ, "token-for-test-client");
        assert_cmpint (expires_in, CompareOperator.GT, 500);
        assert_cmpint (mock.delegations, CompareOperator.EQ, 1);
        assert_cmpstr (get_token (object, out expires_in), CompareOperator.EQ, token);

        /* Sign in again, as the same person and then as another */
        sign_in_again (object);
        mock.subject = "person-2";
        try {
            sign_in_again (object);
            assert_not_reached ();
        } catch (Error e) {
            assert_true (e is Goa.Error.FAILED);
        }

        mock.subject = "person-1";
        sign_in_again (object);

        /* A refresh token the server no longer takes marks the account */
        mock.access_lifetime = 30;
        sign_in_again (object);
        ensure_credentials (object);
        assert_cmpint (mock.refreshes, CompareOperator.GT, 0);
        mock.current_refresh_token = "revoked";
        try {
            ensure_credentials (object);
            assert_not_reached ();
        } catch (Error e) {
            assert_true (e is Goa.Error.NOT_AUTHORIZED);
        }

        /* Removing the account removes what its windows kept */
        assert_cmpuint (sessions (), CompareOperator.EQ, 1);
        AsyncResult? removed = null;
        account.call_remove.begin (null, (source, res) => removed = res);
        run_until (() => removed != null);
        account.call_remove.end (removed);
        run_until (() => accounts () == 0 && sessions () == 0);
    } catch (Error e) {
        assert_no_error (e);
    }

    declare_this_program (self, null);
}

private Subprocess start (string[] argv, string? input = null) {
    try {
        var flags = input != null ? SubprocessFlags.STDIN_PIPE : SubprocessFlags.NONE;
        var process = new Subprocess.newv (argv, flags);
        if (input != null) {
            var pipe = process.get_stdin_pipe ();
            pipe.write (input.data);
            pipe.close ();
        }

        return process;
    } catch (Error e) {
        error ("%s: %s", argv[0], e.message);
    }
}

public static int main (string[] args) {
    OwnDirs.use_own_dirs ();
    foreach (unowned var name in new string[] { "http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY" }) {
        Environment.unset_variable (name);
    }

    Test.init (ref args);
    var build_dir = Path.get_dirname (Path.get_dirname (args[0]));

    /* up() takes the display away, which this test is all about */
    var display = Environment.get_variable ("DISPLAY");
    var xauthority = Environment.get_variable ("XAUTHORITY");
    bus = new TestDBus (TestDBusFlags.NONE);
    bus.up ();
    Environment.set_variable ("DISPLAY", display ?? "", true);
    if (xauthority != null) {
        Environment.set_variable ("XAUTHORITY", xauthority, true);
    }

    string[] command = { "gnome-keyring-daemon", "--foreground", "--unlock", "--components=secrets" };
    /* As root in a container it cannot keep CAP_IPC_LOCK and gives up; with no capabilities it does not try */
    if (Posix.getuid () == 0) {
        string[] bare = { "setpriv", "--bounding-set=-all", "--inh-caps=-all" };
        foreach (unowned string argument in command) {
            bare += argument;
        }

        command = bare;
    }

    var keyring = start (command, "test");

    try {
        mock = new Mock.MockServer (47213);
    } catch (Error e) {
        error ("%s", e.message);
    }

    Adw.init ();
    window = new Adw.Window () { default_width = 800, default_height = 800 };
    window.present ();
    wait (1000);

    var daemon = start ({ Path.build_filename (build_dir, "src", "daemon", "goa-daemon") });
    wait (1000);
    try {
        client = new Goa.Client.sync ();
    } catch (Error e) {
        error ("%s", e.message);
    }

    Test.add_func ("/account", test_account);
    var result = Test.run ();

    /* SIGINT, so that the daemon ends by itself */
    daemon.send_signal (Posix.Signal.INT);
    keyring.send_signal (Posix.Signal.TERM);
    try {
        daemon.wait ();
        keyring.wait ();
    } catch (Error e) {
        warning ("%s", e.message);
    }

    mock.stop ();
    window.destroy ();
    bus.stop ();
    return result;
}
