# What an Oculus Desktop account does that needs no user interface: tests link this directly
gio_unix_dep = dependency('gio-unix-2.0')
gnutls_dep = dependency('gnutls')

libgoa_oculus = static_library('goa-oculus',
  [
    'approval-helper.vala',
    'broker.vala',
    'bus-caller.vala',
    'caller.vala',
    'crypto.vala',
    'dpop.vala',
    'errors.vala',
    'sign-in.vala',
    'token-client.vala',
    'web-session.vala',
    'vapi/goa-oculus-gnutls.vapi',
  ],
  dependencies: [glib_dep, gio_dep, gio_unix_dep, gnutls_dep, json_glib_dep, libsoup_dep, meson.get_compiler('vala').find_library('posix')],
  vala_args: ['--target-glib=2.84'],
  pic: true,
)

libgoa_oculus_dep = declare_dependency(
  link_with: libgoa_oculus,
  include_directories: include_directories('.'),
  dependencies: [glib_dep, gio_dep, gio_unix_dep, gnutls_dep, json_glib_dep, libsoup_dep],
)
