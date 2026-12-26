/* The tests write accounts.conf and web sessions: in folders of their own, never the user's */
namespace OwnDirs {
    public void use_own_dirs () {
        try {
            var root = DirUtils.make_tmp ("goa-test-XXXXXX");
            Environment.set_variable ("XDG_CONFIG_HOME", Path.build_filename (root, "config"), true);
            Environment.set_variable ("XDG_DATA_HOME", Path.build_filename (root, "data"), true);
            Environment.set_variable ("XDG_CACHE_HOME", Path.build_filename (root, "cache"), true);
        } catch (Error e) {
            error ("%s", e.message);
        }
    }
}
