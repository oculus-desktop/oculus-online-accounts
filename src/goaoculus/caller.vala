/*
 * Oculus Desktop accounts: which app is asking for a token. SPDX-License-Identifier: LGPL-2.0-or-later
 *
 * Everything here is read from the system, never taken from what the caller says about itself. A Flatpak app
 * is named by its .flatpak-info; its bus connection is its xdg-dbus-proxy, which carries the same file. Any
 * other program is trusted only as far as the immutable image goes: the program it runs and the .desktop file
 * that names it both have to be in the image's /usr.
 */
namespace GoaOculus {
    public const string CLIENT_ID_KEY = "X-Oculus-ClientId";

    private const string[] INTERPRETERS = { "python", "bash", "sh", "dash", "gjs", "perl", "ruby", "node" };

    public class CallerResolver {
        private string proc_dir;
        private string usr_dir;

        /* The directories are the system's but for tests */
        public CallerResolver (string proc_dir = "/proc", string usr_dir = "/usr") {
            this.proc_dir = proc_dir;
            this.usr_dir = usr_dir;
        }

        public Target resolve (uint pid) throws Error {
            var process = Path.build_filename (proc_dir, pid.to_string ());
            var flatpak = flatpak_app (process);
            if (flatpak != null) {
                return new Target.flatpak (flatpak);
            }

            return new Target.client (host_client (process));
        }

        /* The app's ID, or null for a process outside Flatpak */
        private string? flatpak_app (string process) throws Error {
            var path = Path.build_filename (process, "root", ".flatpak-info");
            Posix.Stat info;
            if (Posix.lstat (path, out info) != 0) {
                if (errno == Posix.ENOENT) {
                    /* No such file, as long as the process and its root can be looked at */
                    if (Posix.stat (Path.build_filename (process, "root"), out info) == 0) {
                        return null;
                    }
                }

                throw new Error.NOT_AUTHORIZED ("Cannot tell which app is asking");
            }

            var file = new KeyFile ();
            try {
                file.load_from_file (path, KeyFileFlags.NONE);
                var name = file.get_string ("Application", "name");
                if (name != "") {
                    return name;
                }
            } catch (GLib.Error e) {
                debug ("%s: %s", path, e.message);
            }

            throw new Error.NOT_AUTHORIZED ("This sandbox is not an app");
        }

        /* The client ID in the .desktop file of a program of the OS */
        private string host_client (string process) throws Error {
            var program = program_of (process);
            var client = client_of_unit (process, program);
            if (client != null) {
                return client;
            }

            var applications = Path.build_filename (usr_dir, "share", "applications");
            var found = new GenericSet<string> (str_hash, str_equal);
            try {
                var directory = Dir.open (applications);
                unowned string? name;
                while ((name = directory.read_name ()) != null) {
                    if (name.has_suffix (".desktop")) {
                        var id = declared_client (Path.build_filename (applications, name), program);
                        if (id != null) {
                            found.add (id);
                            client = id;
                        }
                    }
                }
            } catch (FileError e) {
                debug ("%s: %s", applications, e.message);
            }

            if (found.length != 1) {
                throw new Error.NOT_AUTHORIZED (
                    found.length == 0 ? "No app of the system declares %s".printf (CLIENT_ID_KEY)
                        : "More than one client ID is declared for this program"
                );
            }

            return client;
        }

        /* The file the process runs: its executable, or the script its interpreter was given. It has to be
         * the image's own, which the same file on this side of any container shows. */
        private string program_of (string process) throws Error {
            var exe = Path.build_filename (process, "exe");
            var path = link_target (exe);
            require_image_file (path, exe);

            var name = Path.get_basename (path);
            if (!is_interpreter (name)) {
                return path;
            }

            var script = script_of (process);
            if (script == null) {
                throw new Error.NOT_AUTHORIZED ("Cannot tell which program %s is running", name);
            }

            require_image_file (script, script);
            return script;
        }

        private static string link_target (string link) throws Error {
            try {
                return FileUtils.read_link (link);
            } catch (FileError e) {
                throw new Error.NOT_AUTHORIZED ("Cannot tell which program is asking");
            }
        }

        private void require_image_file (string path, string running) throws Error {
            Posix.Stat ours = {}, theirs = {};
            if (path.has_prefix (usr_dir + "/")
                && !path.has_prefix (usr_dir + "/local/")
                && !("/../" in path)
                && Posix.stat (path, out ours) == 0
                && Posix.stat (running, out theirs) == 0
                && ours.st_dev == theirs.st_dev
                && ours.st_ino == theirs.st_ino) {
                return;
            }

            throw new Error.NOT_AUTHORIZED ("Only programs of the system can ask outside Flatpak");
        }

        private static bool is_interpreter (string name) {
            foreach (unowned string interpreter in INTERPRETERS) {
                /* python3, python3.14 */
                if (name.has_prefix (interpreter)) {
                    var rest = name.substring (interpreter.length);
                    if (rest == "" || rest.get_char (0).isdigit ()) {
                        return true;
                    }
                }
            }

            return false;
        }

        private static string? script_of (string process) {
            uint8[] contents;
            try {
                FileUtils.get_data (Path.build_filename (process, "cmdline"), out contents);
            } catch (FileError e) {
                return null;
            }

            var arguments = new GenericArray<unowned string> ();
            for (int start = 0; start < contents.length;) {
                unowned string argument = (string) (&contents[start]);
                arguments.add (argument);
                start += argument.length + 1;
            }

            return script_argument (arguments.data, 1);
        }

        /* The first argument that is not an option, unless the program comes from somewhere else */
        private static string? script_argument (string[] arguments, int first) {
            for (int i = first; i < arguments.length; i++) {
                unowned string argument = arguments[i];
                if (argument == "-c" || argument == "-m" || argument == "-e") {
                    return null;
                }

                if (!argument.has_prefix ("-")) {
                    return Path.is_absolute (argument) ? argument : null;
                }
            }

            return null;
        }

        /* The program a .desktop file starts, as a full path */
        private string? program_of_entry (KeyFile file) {
            string[] arguments;
            try {
                Shell.parse_argv (file.get_string ("Desktop Entry", "Exec"), out arguments);
            } catch (GLib.Error e) {
                return null;
            }

            int i = 0;
            if (i < arguments.length && Path.get_basename (arguments[i]) == "env") {
                i++;
                while (i < arguments.length && ("=" in arguments[i] || arguments[i].has_prefix ("-"))) {
                    i++;
                }
            }

            if (i >= arguments.length) {
                return null;
            }

            if (is_interpreter (Path.get_basename (arguments[i]))) {
                return script_argument (arguments, i + 1);
            }

            return Path.is_absolute (arguments[i]) ? arguments[i]
                : Path.build_filename (usr_dir, "bin", arguments[i]);
        }

        /* The client ID a .desktop file declares, when it is the file of this program */
        private string? declared_client (string path, string program) {
            var file = new KeyFile ();
            try {
                file.load_from_file (path, KeyFileFlags.NONE);
                var client = file.get_string ("Desktop Entry", CLIENT_ID_KEY).strip ();
                var started = program_of_entry (file);
                if (client == "" || started == null) {
                    return null;
                }

                Posix.Stat running = {}, entry = {};
                if (Posix.stat (program, out running) != 0 || Posix.stat (started, out entry) != 0
                    || running.st_dev != entry.st_dev || running.st_ino != entry.st_ino) {
                    return null;
                }

                return client;
            } catch (GLib.Error e) {
                return null;
            }
        }

        /* Tells apps that share a program apart: systemd names their units app-[launcher-]ID-… */
        private string? client_of_unit (string process, string program) {
            string cgroup;
            try {
                FileUtils.get_contents (Path.build_filename (process, "cgroup"), out cgroup);
            } catch (FileError e) {
                return null;
            }

            var unit = Path.get_basename (cgroup.strip ());
            if (!unit.has_prefix ("app-")) {
                return null;
            }

            string name;
            if (unit.has_suffix (".scope")) {
                /* The last part is a number that tells the instances apart */
                name = unit.substring (4, unit.length - 4 - ".scope".length);
                var dash = name.last_index_of_char ('-');
                name = dash < 0 ? name : name.substring (0, dash);
            } else if (unit.has_suffix (".service")) {
                name = unit.substring (4, unit.length - 4 - ".service".length);
                var at = name.index_of_char ('@');
                name = at < 0 ? name : name.substring (0, at);
            } else {
                return null;
            }

            /* The ID's own dashes are escaped, so the last one ends the launcher's name */
            var launcher = name.last_index_of_char ('-');
            var id = name.substring (launcher + 1).replace ("\\x2d", "-");
            if (id == "" || "/" in id) {
                return null;
            }

            return declared_client (Path.build_filename (usr_dir, "share", "applications", id + ".desktop"), program);
        }
    }
}
