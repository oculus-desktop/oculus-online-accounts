libgoa_backend_headers_built = []

libgoa_backend_sources = files(
  'goaauthflowbutton.c',
  'goaoauth2provider.c',
  'goabackendinit.c',
  'goadavclient.c',
  'goadavconfig.c',
  'goaewsclient.c',
  'goaexchangeprovider.c',
  'goagoogleprovider.c',
  'goaimapauthlogin.c',
  'goaimapsmtpprovider.c',
  'goamailauth.c',
  'goamailclient.c',
  'goamailconfig.c',
  'goamsgraphprovider.c',
  'goaobjectskeletonutils.c',
  'goaowncloudprovider.c',
  'goaprovider.vala',
  'vapi/goabackend-enums.vapi',
  'oculusprovider.vala',
  'oculuswebpage.vala',
  'goaproviderdialog.c',
  'goarestproxy.c',
  'goaserviceconfig.c',
  'goasmtpauth.c',
  'goasouplogger.c',
  'goautils.c',
  'goawebdavprovider.c',
)

enum_headers = files('goabackendenums.h')

headers = enum_headers + files(
  'goabackend.h',
  'goaprovider.h'
)

install_headers(
  headers,
  install_dir: join_paths(goa_pkgincludedir, 'goabackend')
)

enum_sources = gnome.mkenums_simple(
  'goabackendenumtypes',
  body_prefix: '#include <glib-object.h>',
  sources: enum_headers,
  install_header: true,
  install_dir: join_paths(goa_pkgincludedir, 'goabackend')
)

libgoa_backend_headers_built += enum_sources[1]
libgoa_backend_sources += enum_sources

priv_enum_sources = gnome.mkenums_simple(
  'goabackendenumtypes-priv',
  body_prefix: '#include <glib-object.h>',
  sources: [
    'goabackendenums-priv.h',
    'goaproviderdialog.h',
  ],
  install_header: false,
)

libgoa_backend_headers_built += priv_enum_sources[1]
libgoa_backend_sources += priv_enum_sources

incs = common_incs

webkitgtk_dep = dependency('webkitgtk-6.0')

deps = [
  gtk_dep,
  json_glib_dep,
  libadwaita_dep,
  libgoa_dep,
  libsecret_dep,
  libsoup_dep,
  libxml_dep,
  rest_dep,
  webkitgtk_dep,
  libgoa_oculus_dep,
]

# A test build signs in to the tests' own server and takes the test programs for programs of the system
if get_option('oculus_test_server')
  oculus_issuer = 'http://127.0.0.1:47213'
  oculus_helper = meson.current_build_dir() / 'goa-oculus-approval'
  oculus_usr_dir = meson.project_build_root() / 'tests'
else
  oculus_issuer = get_option('oculus_issuer')
  oculus_helper = goa_libexecdir / 'goa-oculus-approval'
  oculus_usr_dir = '/usr'
endif

oculus_cflags = [
  '-DGOA_OCULUS_ISSUER="@0@"'.format(oculus_issuer),
]

cflags = oculus_cflags + [
  '-DGOA_OCULUS_CLIENT_ID="@0@"'.format(get_option('oculus_client_id')),
  '-DGOA_OCULUS_REDIRECT_URI="com.oculusdesktop.onlineaccounts:/callback"',
  '-DGOA_OCULUS_HELPER_PATH="@0@"'.format(oculus_helper),
  '-DGOA_OCULUS_USR_DIR="@0@"'.format(oculus_usr_dir),
  '-DG_LOG_DOMAIN="GoaBackend"',
  '-DGOA_API_IS_SUBJECT_TO_CHANGE',
  '-DGOA_BACKEND_COMPILATION',
  '-DGOA_CONF_FILENAME="@0@"'.format(join_paths(get_option('sysconfdir'), 'goa.conf')),
  '-DPACKAGE_LOCALE_DIR="@0@"'.format(goa_localedir),
]

if enable_fedora
  libgoa_backend_sources += files('goakerberosprovider.c')
  libgoa_backend_sources += files('goafedoraprovider.c')
elif enable_kerberos
  libgoa_backend_sources += files('goakerberosprovider.c')
endif

if enable_fedora or enable_kerberos
  libgoa_backend_sources += identity_dbus_sources + identity_error_sources
  incs += goaidentity_inc
  deps += [gcr_dep]
endif

# What is written in Vala. The providers still in C are switched on the way goaprovider.c did it with #ifdef.
assert(enable_introspection and enable_vapi, 'goabackend is partly Vala and needs the goa vapi')

# --abi-stability: without it valac gives GoaProvider a private pointer, which the C providers' instance structs
# have no room for
vala_args = ['--target-glib=2.84', '--abi-stability']
foreach provider, enabled : {
  'GOA_OCULUS': true,
  'GOA_GOOGLE': enable_google,
  'GOA_OWNCLOUD': get_option('owncloud'),
  'GOA_EXCHANGE': enable_exchange,
  'GOA_FEDORA': enable_fedora,
  'GOA_IMAP_SMTP': enable_imap_smtp,
  'GOA_WEBDAV': get_option('webdav'),
  'GOA_KERBEROS': enable_kerberos or enable_fedora,
  'GOA_MS_GRAPH': get_option('ms_graph'),
}
  if enabled
    vala_args += ['-D', provider]
  endif
endforeach

cflags += ['-include', 'config.h']
deps += [libgoa_vapi]

libgoa_backend = shared_library(
  goa_backend_api_name,
  libgoa_backend_sources,
  version: goa_backend_libversion,
  include_directories: incs,
  dependencies: deps,
  c_args: cflags,
  vala_args: vala_args,
  install: true
)

libgoa_backend_dep = declare_dependency(
  sources: libgoa_backend_headers_built,
  include_directories: src_inc,
  dependencies: [gtk_dep, libgoa_dep],
  link_with: libgoa_backend
)

meson.override_dependency(goa_backend_api_name, libgoa_backend_dep)

pkg.generate(
  libraries: libgoa_backend,
  version: goa_version,
  name: 'Goa Backends',
  description: 'Backends for GNOME Online Accounts Library',
  filebase: goa_backend_api_name,
  subdirs: goa_api_name,
  requires: [goa_api_name, 'gtk4', 'libadwaita-1'],
  variables: 'exec_prefix=${prefix}'
)

executable('goa-oauth2-handler',
  'goaoauth2handler.c',
  dependencies: [
    glib_dep,
    gio_dep,
  ],
  c_args: [
    '-DG_LOG_DOMAIN="@0@"'.format('goa-oauth2-handler'),
  ],
  include_directories: common_incs,
  install: true,
  install_dir: goa_libexecdir,
)

# The window where the person allows an app: the daemon has none of its own
executable('goa-oculus-approval',
  ['oculusapproval.vala', 'oculuswebpage.vala'],
  dependencies: [libadwaita_dep, webkitgtk_dep, libgoa_oculus_dep, meson.get_compiler('vala').find_library('posix')],
  c_args: oculus_cflags + [
    '-DG_LOG_DOMAIN="goa-oculus-approval"',
    '-DGETTEXT_PACKAGE="gnome-online-accounts"',
    '-include', 'glib/gi18n-lib.h',
  ],
  vala_args: ['--target-glib=2.84'],
  include_directories: common_incs,
  install: true,
  install_dir: goa_libexecdir,
)
