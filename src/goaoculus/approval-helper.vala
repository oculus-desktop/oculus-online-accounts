/*
 * Oculus Desktop accounts: the approval window, a program of its own because the daemon has none.
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */
namespace GoaOculus {
    public class ApprovalHelper : Object, ApprovalUi {
        private string program;
        private string session_name;

        public ApprovalHelper (string program, string session_name) {
            this.program = program;
            this.session_name = session_name;
        }

        public Approval open (string uri) throws GLib.Error {
            var process = new Subprocess (SubprocessFlags.NONE, program, session_name, uri);
            return new ApprovalProcess (process);
        }
    }

    private class ApprovalProcess : Object, Approval {
        private Subprocess process;
        private int ended;

        public bool closed {
            get { return AtomicInt.get (ref ended) != 0; }
        }

        public ApprovalProcess (Subprocess process) {
            this.process = process;
            new Thread<void> ("oculus-window", reap);
        }

        private void reap () {
            try {
                process.wait ();
            } catch (GLib.Error e) {
                warning ("Lost the approval window: %s", e.message);
            }

            AtomicInt.set (ref ended, 1);
        }

        public void close () {
            process.send_signal (Posix.Signal.TERM);
        }
    }
}
