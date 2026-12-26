# GLib.Test programs. The end-to-end one needs a build with -Doculus_test_server=true and is skipped otherwise.
vapi_dir = meson.current_source_dir() / 'vapi'
posix_dep = meson.get_compiler('vala').find_library('posix')

test_env = environment()
test_env.set('GSETTINGS_BACKEND', 'memory')
test_env.set('G_DEBUG', 'gc-friendly')
# Portals would be started on the test's bus, and outlive it
test_env.set('GDK_DEBUG', 'no-portals')

test_oculus = executable('test-oculus',
  ['test-oculus.vala', 'mock-server.vala', 'vapi/test-gnutls.vapi'],
  dependencies: [libgoa_oculus_dep, posix_dep],
  vala_args: ['--target-glib=2.84'],
)
test('oculus', test_oculus, env: test_env, protocol: 'tap', timeout: 120)

test_providers = executable('test-providers',
  ['test-providers.vala', 'test-dirs.vala', '../src/goabackend/vapi/goabackend-enums.vapi'],
  dependencies: [libgoa_backend_dep, libgoa_dep, libgoa_vapi, libadwaita_dep, posix_dep],
  vala_args: ['--target-glib=2.84'],
  c_args: ['-DGOA_API_IS_SUBJECT_TO_CHANGE', '-DGOA_BACKEND_COMPILATION'],
  include_directories: common_incs,
)
test('providers', test_providers, env: test_env, protocol: 'tap', timeout: 120)

if get_option('oculus_test_server')
  test_account = executable('test-account',
    ['test-account.vala', 'test-dirs.vala', 'mock-server.vala', '../src/goabackend/vapi/goabackend-enums.vapi'],
    dependencies: [libgoa_backend_dep, libgoa_dep, libgoa_vapi, libgoa_oculus_dep, libadwaita_dep, posix_dep],
    vala_args: ['--target-glib=2.84'],
    c_args: ['-DGOA_API_IS_SUBJECT_TO_CHANGE', '-DGOA_BACKEND_COMPILATION'],
    include_directories: common_incs,
  )
  test('account', test_account, env: test_env, protocol: 'tap', timeout: 180)
endif
