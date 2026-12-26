/*
 * Oculus Desktop accounts: the program at the other end of a D-Bus call. SPDX-License-Identifier: LGPL-2.0-or-later
 *
 * The bus says which process it is; nothing the caller sends is used.
 */
namespace GoaOculus {
    public class BusCaller : Object {
        /* Cancelled when the caller leaves the bus */
        public Cancellable gone { get; private set; default = new Cancellable (); }

        private DBusConnection connection;
        private string sender;
        private uint subscription;

        /* Made where the main loop runs, which is where leaving the bus is heard of */
        public BusCaller (DBusConnection connection, string sender) {
            this.connection = connection;
            this.sender = sender;
            subscription = watch (connection, sender, gone);
        }

        public void release () {
            if (subscription != 0) {
                connection.signal_unsubscribe (subscription);
                subscription = 0;
            }
        }

        private static uint watch (DBusConnection connection, string sender, Cancellable gone) {
            return connection.signal_subscribe (
                "org.freedesktop.DBus",
                "org.freedesktop.DBus",
                "NameOwnerChanged",
                "/org/freedesktop/DBus",
                sender,
                DBusSignalFlags.NONE,
                (bus, name, path, iface, signal_name, parameters) => {
                    string new_owner;
                    parameters.get_child (2, "s", out new_owner);
                    if (new_owner == "") {
                        gone.cancel ();
                    }
                }
            );
        }

        public Target identify (CallerResolver resolver) throws GLib.Error {
            UnixFDList fds;
            var reply = connection.call_with_unix_fd_list_sync (
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "GetConnectionCredentials",
                new Variant ("(s)", sender),
                new VariantType ("(a{sv})"),
                DBusCallFlags.NONE,
                -1,
                null,
                out fds,
                gone
            );
            var credentials = new VariantDict (reply.get_child_value (0));

            int32 index = -1;
            var pidfd = -1;
            if (fds != null && credentials.lookup ("ProcessFD", "h", ref index)) {
                pidfd = fds.get (index);
            }

            try {
                uint32 pid = 0;
                if (pidfd >= 0) {
                    pid = pid_of (pidfd);
                } else if (!credentials.lookup ("ProcessID", "u", out pid)) {
                    throw new Error.NOT_AUTHORIZED ("The bus does not say which program is calling");
                }

                var target = resolver.resolve (pid);

                /* Had it exited while /proc was read, its number could name another process by now */
                if (pidfd >= 0 && exited (pidfd)) {
                    throw new Error.NOT_AUTHORIZED ("The calling program has exited");
                }

                return target;
            } finally {
                if (pidfd >= 0) {
                    Posix.close (pidfd);
                }
            }
        }

        private static uint32 pid_of (int pidfd) throws GLib.Error {
            string info;
            FileUtils.get_contents ("/proc/self/fdinfo/%d".printf (pidfd), out info);
            foreach (unowned var line in info.split ("\n")) {
                if (line.has_prefix ("Pid:")) {
                    var pid = int.parse (line.substring (4).strip ());
                    if (pid > 0) {
                        return pid;
                    }
                }
            }

            throw new Error.NOT_AUTHORIZED ("The calling program has exited");
        }

        /* A pidfd becomes readable when its process ends */
        private static bool exited (int pidfd) {
            Posix.pollfd[] fds = { Posix.pollfd () { fd = pidfd, events = Posix.POLLIN } };
            return Posix.poll (fds, 0) != 0;
        }
    }
}
