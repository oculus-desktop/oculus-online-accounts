/*
 * The Oculus Desktop account without its user interface. SPDX-License-Identifier: LGPL-2.0-or-later
 */
using GoaOculus;

private class MemoryStore : Object, CredentialStore {
    public Variant? credentials;
    public int saves = 0;

    public Variant load (Cancellable? cancellable) throws GLib.Error {
        if (credentials == null) {
            throw new GoaOculus.Error.NOT_AUTHORIZED ("Nothing stored");
        }

        return credentials;
    }

    public void save (Variant credentials, Cancellable? cancellable) throws GLib.Error {
        this.credentials = credentials;
        saves++;
    }
}

private class FakeApproval : Object, Approval {
    public bool dismissed = false;
    public bool was_closed = false;

    public bool closed {
        get { return dismissed; }
    }

    public void close () {
        was_closed = true;
    }
}

private class FakeUi : Object, ApprovalUi {
    public FakeApproval window = new FakeApproval ();
    public int opened = 0;
    public string uri = "";
    public bool broken = false;

    public Approval open (string uri) throws GLib.Error {
        if (broken) {
            throw new GoaOculus.Error.FAILED ("No window");
        }

        this.uri = uri;
        opened++;
        return window;
    }
}

/* A signed-in account against the mock server */
private class Account {
    public Mock.MockServer mock;
    public Server server;
    public MemoryStore store = new MemoryStore ();
    public FakeUi ui = new FakeUi ();
    public Broker broker;
    public DeviceKey key;

    public Account () {
        try {
            mock = new Mock.MockServer ();
            server = new Server (mock.issuer, Mock.CLIENT_ID, Mock.REDIRECT_URI);
            key = DeviceKey.generate ();
            var tokens = new TokenResponse () {
                access_token = "subject-0",
                refresh_token = "refresh-0",
                expires_in = 600
            };
            store.credentials = new GoaOculus.Credentials (tokens, key.to_pem ()).to_variant ();
        } catch (GLib.Error e) {
            error ("%s", e.message);
        }

        broker = new Broker (server, store, ui);
        broker.poll_interval = 1;
    }

    /* The subject token as if it were about to run out */
    public void expire () {
        try {
            var credentials = new GoaOculus.Credentials.from_variant (store.credentials);
            credentials.expires_at = get_real_time () / TimeSpan.SECOND + 10;
            store.credentials = credentials.to_variant ();
        } catch (GLib.Error e) {
            error ("%s", e.message);
        }
    }

    ~Account () {
        mock.stop ();
    }
}

private Target app (string id = "org.example.App") {
    return new Target.flatpak (id);
}

private Json.Object decode_part (string part) throws GLib.Error {
    var parser = new Json.Parser ();
    var data = base64url_decode (part);
    parser.load_from_data ((string) data, data.length);
    return parser.get_root ().dup_object ();
}

private void test_encoding () {
    assert_cmpstr (base64url_encode ({ 0xfb, 0xff }), CompareOperator.EQ, "-_8");
    assert_cmpint (base64url_decode ("-_8").length, CompareOperator.EQ, 2);
    /* The S256 challenge is base64url of the SHA-256 */
    assert_cmpstr (code_challenge ("abc"), CompareOperator.EQ, "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0");
    try {
        assert_cmpstr (random_token (), CompareOperator.NE, random_token ());
    } catch (GLib.Error e) {
        assert_no_error (e);
    }
}

private void test_dpop () {
    try {
        var key = DeviceKey.generate ();
        var again = DeviceKey.from_pem (key.to_pem ());
        var proof = again.proof ("POST", "https://accounts.oculusdesktop.com/token");
        var parts = proof.split (".");
        assert_cmpint (parts.length, CompareOperator.EQ, 3);

        var header = decode_part (parts[0]);
        assert_cmpstr (header.get_string_member ("typ"), CompareOperator.EQ, "dpop+jwt");
        assert_cmpstr (header.get_string_member ("alg"), CompareOperator.EQ, "ES256");
        var jwk = header.get_object_member ("jwk");
        assert_false (jwk.has_member ("d"));

        var claims = decode_part (parts[1]);
        assert_cmpstr (claims.get_string_member ("htm"), CompareOperator.EQ, "POST");
        assert_cmpstr (
            claims.get_string_member ("htu"),
            CompareOperator.EQ,
            "https://accounts.oculusdesktop.com/token"
        );
        var now = get_real_time () / TimeSpan.SECOND;
        assert_cmpint ((int) (now - claims.get_int_member ("iat")).abs (), CompareOperator.LT, 5);

        var second = decode_part (again.proof ("POST", "u").split (".")[1]);
        assert_cmpstr (claims.get_string_member ("jti"), CompareOperator.NE, second.get_string_member ("jti"));

        /* The signature is good for the key in the header */
        var x = base64url_decode (jwk.get_string_member ("x"));
        var y = base64url_decode (jwk.get_string_member ("y"));
        var raw = base64url_decode (parts[2]);
        assert_cmpint (raw.length, CompareOperator.EQ, 64);

        TestTls.Key public_key;
        assert_cmpint (TestTls.Key.init (out public_key), CompareOperator.EQ, 0);
        var px = TestTls.Datum () { data = x, size = x.length };
        var py = TestTls.Datum () { data = y, size = y.length };
        assert_cmpint (public_key.import_ecc_raw (TestTls.CURVE_P256, &px, &py), CompareOperator.EQ, 0);
        var r = TestTls.Datum () { data = raw, size = 32 };
        var s = TestTls.Datum () { data = &raw[32], size = 32 };
        TestTls.Datum der;
        assert_cmpint (TestTls.encode_rs_value (out der, &r, &s), CompareOperator.EQ, 0);
        var signed = (parts[0] + "." + parts[1]).data;
        var input = TestTls.Datum () { data = signed, size = signed.length };
        assert_cmpint (
            public_key.verify_data2 (TestTls.SIGN_ECDSA_SHA256, 0, &input, &der),
            CompareOperator.GE,
            0
        );
        TestTls.free (der.data);
    } catch (GLib.Error e) {
        assert_no_error (e);
    }

    try {
        DeviceKey.from_pem ("not a key");
        assert_not_reached ();
    } catch (GLib.Error e) {
        assert_true (e is GoaOculus.Error.FAILED);
    }
}

private void test_sign_in () {
    var account = new Account ();
    try {
        var sign_in = new SignIn (account.server);
        var uri = sign_in.authorization_uri ();
        assert_true (uri.has_prefix (account.mock.issuer + "/authorize?response_type=code&"));
        var fields = Uri.parse_params (uri.substring (uri.index_of_char ('?') + 1), -1, "&", UriParamsFlags.NONE);
        assert_cmpstr (fields["scope"], CompareOperator.EQ, SCOPES);
        assert_cmpstr (fields["code_challenge_method"], CompareOperator.EQ, "S256");
        assert_true (sign_in.is_callback (Mock.REDIRECT_URI + "?code=x"));
        assert_false (sign_in.is_callback (Mock.REDIRECT_URI + "-else?code=x"));

        account.mock.id_token_override = account.mock.id_token (fields["nonce"]);
        var callback = "%s?code=the-code&state=%s".printf (Mock.REDIRECT_URI, fields["state"]);
        Identity identity;
        var tokens = sign_in.finish (callback, new TokenClient (account.server, account.key), out identity);
        assert_cmpstr (tokens.refresh_token, CompareOperator.EQ, "refresh-1");
        assert_cmpstr (identity.subject, CompareOperator.EQ, "person-1");
        assert_cmpstr (identity.name, CompareOperator.EQ, "person-1@example.com");
    } catch (GLib.Error e) {
        assert_no_error (e);
    }
}

/* One sign-in that has to fail; spoil changes the server or the callback */
private delegate string Spoil (Account account, string nonce, string state);

private void refused (Spoil spoil) {
    var account = new Account ();
    try {
        var sign_in = new SignIn (account.server);
        var uri = sign_in.authorization_uri ();
        var fields = Uri.parse_params (uri.substring (uri.index_of_char ('?') + 1), -1, "&", UriParamsFlags.NONE);
        account.mock.id_token_override = account.mock.id_token (fields["nonce"]);
        var callback = spoil (account, fields["nonce"], fields["state"]);
        Identity identity;
        sign_in.finish (callback, new TokenClient (account.server, account.key), out identity);
        assert_not_reached ();
    } catch (GLib.Error e) {
        assert_true (e is GoaOculus.Error);
    }
}

private string good_callback (string state) {
    return "%s?code=the-code&state=%s".printf (Mock.REDIRECT_URI, state);
}

private void test_sign_in_refused () {
    refused ((account, nonce, state) => good_callback ("another"));
    refused ((account, nonce, state) => "https://example.com/?code=the-code&state=" + state);
    refused ((account, nonce, state) => Mock.REDIRECT_URI + "?error=access_denied&state=" + state);
    refused ((account, nonce, state) => Mock.REDIRECT_URI + "?state=" + state);
    refused ((account, nonce, state) => {
        account.mock.send_refresh_token = false;
        return good_callback (state);
    });
    refused ((account, nonce, state) => {
        account.mock.id_token_override = account.mock.id_token ("another nonce");
        return good_callback (state);
    });
    refused ((account, nonce, state) => {
        account.mock.id_token_override = "nothing";
        return good_callback (state);
    });
    refused ((account, nonce, state) => {
        account.mock.id_token_override = "e30.%s.s".printf (base64url_encode ("[]".data));
        return good_callback (state);
    });
    refused ((account, nonce, state) => {
        account.mock.id_token_override = "e30.%s.s".printf (base64url_encode ("{".data));
        return good_callback (state);
    });
    /* Each claim that must match */
    string[] bad = {
        "{\"iss\":\"https://other\",\"aud\":\"CLIENT\",\"nonce\":\"NONCE\",\"sub\":\"a\",\"exp\":9999999999}",
        "{\"iss\":\"ISSUER\",\"aud\":[\"other\"],\"nonce\":\"NONCE\",\"sub\":\"a\",\"exp\":9999999999}",
        "{\"iss\":\"ISSUER\",\"aud\":[\"CLIENT\"],\"nonce\":\"NONCE\",\"sub\":\"a\",\"exp\":1}",
        "{\"iss\":\"ISSUER\",\"aud\":[\"CLIENT\"],\"nonce\":\"NONCE\",\"exp\":9999999999}"
    };
    foreach (unowned string claims in bad) {
        refused ((account, nonce, state) => {
            var filled = claims.replace ("ISSUER", account.mock.issuer)
                .replace ("CLIENT", Mock.CLIENT_ID).replace ("NONCE", nonce);
            account.mock.id_token_override = account.mock.id_token (nonce, filled);
            return good_callback (state);
        });
    }
}

private void test_exchange_and_cache () {
    var account = new Account ();
    account.mock.auto_approve = true;
    try {
        var token = account.broker.access_token (app ());
        assert_cmpstr (token.value, CompareOperator.EQ, "token-for-org.example.App");
        assert_cmpint (token.expires_in, CompareOperator.GT, 590);
        assert_cmpstr (
            account.broker.access_token (app ()).value,
            CompareOperator.EQ,
            "token-for-org.example.App"
        );
        assert_cmpint (account.mock.exchanges, CompareOperator.EQ, 1);

        /* Another app gets its own */
        assert_cmpstr (
            account.broker.access_token (new Target.client ("c")).value,
            CompareOperator.EQ,
            "token-for-c"
        );
        assert_cmpint (account.ui.opened, CompareOperator.EQ, 0);
        assert_cmpint (account.mock.refreshes, CompareOperator.EQ, 0);
    } catch (GLib.Error e) {
        assert_no_error (e);
    }
}

private void test_refresh () {
    var account = new Account ();
    account.expire ();
    var tokens = new string[8];
    var threads = new Thread<void>[8];
    for (int i = 0; i < 8; i++) {
        var index = i;
        threads[i] = new Thread<void> ("refresh", () => {
            try {
                TokenClient client;
                int expires_in;
                tokens[index] = account.broker.subject_token (out client, out expires_in);
            } catch (GLib.Error e) {
                assert_no_error (e);
            }
        });
    }

    for (int i = 0; i < 8; i++) {
        threads[i].join ();
        assert_cmpstr (tokens[i], CompareOperator.EQ, "subject-1");
    }

    /* One refresh for all, and the new refresh token kept */
    assert_cmpint (account.mock.refreshes, CompareOperator.EQ, 1);
    assert_cmpint (account.store.saves, CompareOperator.EQ, 1);
    try {
        var credentials = new GoaOculus.Credentials.from_variant (account.store.credentials);
        assert_cmpstr (credentials.refresh_token, CompareOperator.EQ, account.mock.current_refresh_token);
        assert_cmpstr (credentials.refresh_token, CompareOperator.NE, "refresh-0");

        account.expire ();
        TokenClient client;
        int expires_in;
        assert_cmpstr (
            account.broker.subject_token (out client, out expires_in),
            CompareOperator.EQ,
            "subject-2"
        );
    } catch (GLib.Error e) {
        assert_no_error (e);
    }
}

/* What access_token() has to throw, and as what */
private GLib.Error failure (Account account, Cancellable? cancellable = null) {
    try {
        account.broker.access_token (app (), cancellable);
        assert_not_reached ();
    } catch (GLib.Error e) {
        return e;
    }
}

private void test_refresh_refused () {
    var account = new Account ();
    account.expire ();
    account.mock.current_refresh_token = "something else";
    assert_true (failure (account) is GoaOculus.Error.NOT_AUTHORIZED);
    assert_cmpint (account.store.saves, CompareOperator.EQ, 0);

    account.store.credentials = new Variant.parsed ("{'access_token': <'a'>}");
    assert_true (failure (account) is GoaOculus.Error.NOT_AUTHORIZED);
}

private void test_exchange_errors () {
    var account = new Account ();
    account.mock.exchange_errors.push_tail ("access_denied");
    assert_true (failure (account) is GoaOculus.Error.NOT_AUTHORIZED);
    account.mock.exchange_errors.push_tail ("server_error");
    assert_true (failure (account) is GoaOculus.Error.FAILED);

    /* A page that is not the server's is never opened */
    account.mock.interaction_uri = "https://example.com/delegate";
    assert_true (failure (account) is GoaOculus.Error.FAILED);
    assert_cmpint (account.ui.opened, CompareOperator.EQ, 0);

    /* Asked to slow down before there is a page to show */
    account.mock.exchange_errors.push_tail ("slow_down");
    assert_true (failure (account) is GoaOculus.Error.FAILED);

    account.mock.interaction_uri = null;
    account.ui.broken = true;
    assert_true (failure (account) is GoaOculus.Error.FAILED);
}

/* Approves the app, or closes the window, a moment later */
private Thread<void> later (owned SourceFunc action) {
    return new Thread<void> ("later", () => {
        Thread.usleep (1500 * 1000);
        action ();
    });
}

private void test_approval () {
    var account = new Account ();
    var thread = later (() => {
        account.mock.approve ("org.example.App");
        return false;
    });
    var other = new Thread<void> ("second", () => {
        Thread.usleep (200 * 1000);
        try {
            assert_cmpstr (
                account.broker.access_token (app ()).value,
                CompareOperator.EQ,
                "token-for-org.example.App"
            );
        } catch (GLib.Error e) {
            assert_no_error (e);
        }
    });

    try {
        var token = account.broker.access_token (app ());
        assert_cmpstr (token.value, CompareOperator.EQ, "token-for-org.example.App");
    } catch (GLib.Error e) {
        assert_no_error (e);
    }

    thread.join ();
    other.join ();
    /* One window for both calls, closed once allowed */
    assert_cmpint (account.ui.opened, CompareOperator.EQ, 1);
    assert_true (account.ui.window.was_closed);
    assert_true (account.ui.uri.has_prefix (account.mock.issuer + "/delegate?"));
}

private void test_approval_refused () {
    var account = new Account ();
    var thread = later (() => {
        account.ui.window.dismissed = true;
        return false;
    });
    assert_true (failure (account) is GoaOculus.Error.NOT_AUTHORIZED);
    thread.join ();
}

private void test_approval_expires () {
    var account = new Account ();
    account.mock.interaction_lifetime = 1;
    assert_true (failure (account) is GoaOculus.Error.NOT_AUTHORIZED);
}

private void test_caller_gone () {
    var account = new Account ();
    var cancellable = new Cancellable ();
    var thread = later (() => {
        cancellable.cancel ();
        return false;
    });
    assert_true (failure (account, cancellable) is IOError.CANCELLED);
    thread.join ();

    /* Its window goes with it */
    for (int i = 0; i < 50 && !account.ui.window.was_closed; i++) {
        Thread.usleep (100 * 1000);
    }

    assert_true (account.ui.window.was_closed);
}

private void test_web_session () {
    try {
        var session = new WebSession ();
        assert_cmpstr (new WebSession.named (session.name).data_dir, CompareOperator.EQ, session.data_dir);
        DirUtils.create_with_parents (Path.build_filename (session.data_dir, "inner"), 0700);
        FileUtils.set_contents (Path.build_filename (session.data_dir, "inner", "cookies"), "x");
        session.delete ();
        assert_false (FileUtils.test (session.data_dir, FileTest.EXISTS));
        session.delete ();
    } catch (GLib.Error e) {
        assert_no_error (e);
    }

    string[] bad = { "", "..", "a/b", "../x" };
    foreach (unowned string name in bad) {
        try {
            new WebSession.named (name);
            assert_not_reached ();
        } catch (GLib.Error e) {
            assert_true (e is GoaOculus.Error.FAILED);
        }
    }
}

private void test_approval_helper () {
    try {
        var dir = DirUtils.make_tmp ("oculus-XXXXXX");
        var script = Path.build_filename (dir, "helper");
        FileUtils.set_contents (script, "#!/bin/sh\n[ \"$2\" = quit ] && exit 0\nexec sleep 60\n");
        FileUtils.chmod (script, 0700);

        var helper = new ApprovalHelper (script, "session");
        var left = helper.open ("quit");
        var waiting = helper.open ("stay");
        for (int i = 0; i < 100 && !left.closed; i++) {
            Thread.usleep (100 * 1000);
        }

        assert_true (left.closed);
        assert_false (waiting.closed);
        waiting.close ();
        for (int i = 0; i < 100 && !waiting.closed; i++) {
            Thread.usleep (100 * 1000);
        }

        assert_true (waiting.closed);
        FileUtils.remove (script);
        DirUtils.remove (dir);
    } catch (GLib.Error e) {
        assert_no_error (e);
    }
}

/* A made-up /proc and /usr */
private class System {
    public string proc;
    public string usr;
    private string root;

    public System () {
        try {
            root = DirUtils.make_tmp ("oculus-XXXXXX");
        } catch (GLib.Error e) {
            error ("%s", e.message);
        }

        proc = Path.build_filename (root, "proc");
        usr = Path.build_filename (root, "usr");
        DirUtils.create_with_parents (Path.build_filename (usr, "bin"), 0700);
        DirUtils.create_with_parents (Path.build_filename (usr, "local", "bin"), 0700);
        DirUtils.create_with_parents (Path.build_filename (usr, "share", "applications"), 0700);
    }

    public void write (string path, string contents) {
        try {
            DirUtils.create_with_parents (Path.get_dirname (path), 0700);
            FileUtils.set_contents (path, contents);
        } catch (GLib.Error e) {
            error ("%s", e.message);
        }
    }

    public string program (string name) {
        var path = Path.build_filename (usr, name);
        write (path, name);
        return path;
    }

    public void desktop (string id, string exec, string? client) {
        var key = client != null ? "X-Oculus-ClientId=%s\n".printf (client) : "";
        write (
            Path.build_filename (usr, "share", "applications", id + ".desktop"),
            "[Desktop Entry]\nType=Application\nName=x\nExec=%s\n%s".printf (exec, key)
        );
    }

    public void process (uint pid, string exe, string[] cmdline = {}, string cgroup = "0::/user.slice\n") {
        var dir = Path.build_filename (proc, pid.to_string ());
        DirUtils.create_with_parents (Path.build_filename (dir, "root"), 0700);
        FileUtils.symlink (exe, Path.build_filename (dir, "exe"));
        write (Path.build_filename (dir, "cgroup"), cgroup);

        var data = new ByteArray ();
        foreach (unowned string argument in cmdline) {
            data.append (argument.data);
            data.append ({ 0 });
        }

        try {
            FileUtils.set_data (Path.build_filename (dir, "cmdline"), data.data);
        } catch (GLib.Error e) {
            error ("%s", e.message);
        }
    }

    public string? resolve (uint pid) {
        try {
            return new CallerResolver (proc, usr).resolve (pid).key;
        } catch (GLib.Error e) {
            assert_true (e is GoaOculus.Error.NOT_AUTHORIZED);
            return null;
        }
    }
}

private void test_caller_flatpak () {
    var system = new System ();
    var info = "[Application]\nname=org.example.App\n";
    system.write (Path.build_filename (system.proc, "1", "root", ".flatpak-info"), info);
    assert_cmpstr (system.resolve (1), CompareOperator.EQ, "flatpak_app_id=org.example.App");

    system.write (Path.build_filename (system.proc, "2", "root", ".flatpak-info"), "[Runtime]\nname=x\n");
    assert_null (system.resolve (2));
    /* A process that cannot be looked at is nobody */
    assert_null (system.resolve (3));
}

private void test_caller_host () {
    var system = new System ();
    var tool = system.program ("bin/tool");
    system.desktop ("tool", tool + " --flag", "client-tool");
    system.desktop ("unrelated", system.program ("bin/unrelated"), "client-unrelated");
    system.desktop ("plain", tool, null);
    system.process (1, tool);
    assert_cmpstr (system.resolve (1), CompareOperator.EQ, "audience=client-tool");

    /* By name, through env */
    var named = system.program ("bin/named");
    system.desktop ("named", "env A=1 named %U", "client-named");
    system.process (2, named);
    assert_cmpstr (system.resolve (2), CompareOperator.EQ, "audience=client-named");

    /* No declaration */
    var other = system.program ("bin/other");
    system.process (3, other);
    assert_null (system.resolve (3));

    /* Two different declarations */
    system.desktop ("one", other, "a");
    system.desktop ("two", other, "b");
    assert_null (system.resolve (3));

    /* Outside the image */
    var local = system.program ("local/bin/mine");
    system.desktop ("mine", local, "client-mine");
    system.process (4, local);
    assert_null (system.resolve (4));
    system.process (5, "/bin/true");
    assert_null (system.resolve (5));
}

private void test_caller_script () {
    var system = new System ();
    var python = system.program ("bin/python3.14");
    var script = system.program ("bin/script");
    system.desktop ("script", "python3 " + script, "client-script");
    system.process (1, python, { python, "-I", script, "--x" });
    assert_cmpstr (system.resolve (1), CompareOperator.EQ, "audience=client-script");

    system.process (2, python, { python, "-c", "print ()" });
    assert_null (system.resolve (2));
    system.process (3, python, { python, "relative" });
    assert_null (system.resolve (3));
    system.process (4, python, { python });
    assert_null (system.resolve (4));
    system.process (5, python, { python, "/etc/hostname" });
    assert_null (system.resolve (5));
}

private void test_caller_unit () {
    var system = new System ();
    var shared = system.program ("bin/shared");
    system.desktop ("org.example.first-one", shared, "first");
    system.desktop ("second", shared, "second");

    var scope = "0::/user.slice/app-gnome-org.example.first\\x2done-1234.scope\n";
    system.process (1, shared, {}, scope);
    assert_cmpstr (system.resolve (1), CompareOperator.EQ, "audience=first");
    system.process (2, shared, {}, "0::/user.slice/app-second@autostart.service\n");
    assert_cmpstr (system.resolve (2), CompareOperator.EQ, "audience=second");
    /* A unit that names nothing known leaves the two declarations */
    system.process (3, shared, {}, "0::/user.slice/app-gnome-unknown-1.scope\n");
    assert_null (system.resolve (3));
    system.process (4, shared, {}, "0::/user.slice/app-gnome.slice\n");
    assert_null (system.resolve (4));
}

/* Kept to the end: finalizing it waits for every reference to the connections to have gone */
private TestDBus? bus_daemon = null;

/* The D-Bus caller: this process, on a private bus */
private void test_bus_caller () {
    bus_daemon = new TestDBus (TestDBusFlags.NONE);
    bus_daemon.up ();
    unowned var dbus = bus_daemon;
    try {
        var flags = DBusConnectionFlags.AUTHENTICATION_CLIENT | DBusConnectionFlags.MESSAGE_BUS_CONNECTION;
        var service = new DBusConnection.for_address_sync (dbus.get_bus_address (), flags);
        var client = new DBusConnection.for_address_sync (dbus.get_bus_address (), flags);
        var caller = new BusCaller (service, client.unique_name);

        var system = new System ();
        var pid = ((uint) Posix.getpid ()).to_string ();
        system.write (
            Path.build_filename (system.proc, pid, "root", ".flatpak-info"),
            "[Application]\nname=org.example.Caller\n"
        );
        var target = caller.identify (new CallerResolver (system.proc, system.usr));
        assert_cmpstr (target.value, CompareOperator.EQ, "org.example.Caller");

        client.close_sync ();
        var context = MainContext.default ();
        var deadline = get_monotonic_time () + 5 * TimeSpan.SECOND;
        while (!caller.gone.is_cancelled () && get_monotonic_time () < deadline) {
            context.iteration (false);
        }

        assert_true (caller.gone.is_cancelled ());
        caller.release ();
        caller.release ();
        service.close_sync ();
    } catch (GLib.Error e) {
        assert_no_error (e);
    }

    /* Not down(), which waits for every reference to the connections to have gone */
    dbus.stop ();
}

public static int main (string[] args) {
    Test.init (ref args);
    Test.add_func ("/oculus/encoding", test_encoding);
    Test.add_func ("/oculus/dpop", test_dpop);
    Test.add_func ("/oculus/sign-in", test_sign_in);
    Test.add_func ("/oculus/sign-in/refused", test_sign_in_refused);
    Test.add_func ("/oculus/exchange/cache", test_exchange_and_cache);
    Test.add_func ("/oculus/exchange/errors", test_exchange_errors);
    Test.add_func ("/oculus/refresh/parallel", test_refresh);
    Test.add_func ("/oculus/refresh/refused", test_refresh_refused);
    Test.add_func ("/oculus/approval/allowed", test_approval);
    Test.add_func ("/oculus/approval/refused", test_approval_refused);
    Test.add_func ("/oculus/approval/expires", test_approval_expires);
    Test.add_func ("/oculus/approval/caller-gone", test_caller_gone);
    Test.add_func ("/oculus/web-session", test_web_session);
    Test.add_func ("/oculus/approval-helper", test_approval_helper);
    Test.add_func ("/oculus/caller/flatpak", test_caller_flatpak);
    Test.add_func ("/oculus/caller/host", test_caller_host);
    Test.add_func ("/oculus/caller/script", test_caller_script);
    Test.add_func ("/oculus/caller/unit", test_caller_unit);
    Test.add_func ("/oculus/bus-caller", test_bus_caller);
    return Test.run ();
}
