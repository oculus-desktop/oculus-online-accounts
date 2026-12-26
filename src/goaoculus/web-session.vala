/*
 * Oculus Desktop accounts: where a web view keeps the server's cookies. SPDX-License-Identifier: LGPL-2.0-or-later
 *
 * Each account has its own, so that signing in to a second one does not find the first already signed in.
 */
namespace GoaOculus {
    public class WebSession {
        public string name { get; private set; }

        public string data_dir {
            owned get { return Path.build_filename (Environment.get_user_data_dir (), "goa-oculus", name); }
        }

        public string cache_dir {
            owned get { return Path.build_filename (Environment.get_user_cache_dir (), "goa-oculus", name); }
        }

        public WebSession () throws Error {
            name = random_token ();
        }

        /* The name is kept in accounts.conf, which the user can edit, so it must not lead out of its folder */
        public WebSession.named (string name) throws Error {
            if (!/^[A-Za-z0-9_-]+$/.match (name)) {
                throw new Error.FAILED ("Invalid web session name");
            }

            this.name = name;
        }

        public void delete () {
            delete_tree (File.new_for_path (data_dir));
            delete_tree (File.new_for_path (cache_dir));
        }

        private static void delete_tree (File file) {
            try {
                if (file.query_file_type (FileQueryInfoFlags.NOFOLLOW_SYMLINKS) == FileType.DIRECTORY) {
                    var children = file.enumerate_children (
                        FileAttribute.STANDARD_NAME,
                        FileQueryInfoFlags.NOFOLLOW_SYMLINKS
                    );
                    FileInfo? info;
                    while ((info = children.next_file ()) != null) {
                        delete_tree (file.get_child (info.get_name ()));
                    }
                }

                file.delete ();
            } catch (IOError.NOT_FOUND e) {
                /* Nothing to remove */
            } catch (GLib.Error e) {
                warning ("Could not remove %s: %s", file.get_path (), e.message);
            }
        }
    }
}
