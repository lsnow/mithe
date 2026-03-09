project('trojan', 'c',
    version : '1.0.0',
    license : 'GPL-3.0',
    default_options : [
        'c_std=c99',
        'warning_level=2',
        'buildtype=release',
        'default_library=static'
    ]
)

# Compiler flags
c_args = [
    '-D_GNU_SOURCE',
    '-O2'
]

# Dependencies
openssl_dep = dependency('openssl', version : '>=1.1.0')
threads_dep = dependency('threads')

# Source files
sources = files(
    'main.c',
    'client.c',
    'client_pool.c',
    'config.c',
    'connection.c',
    'crypto.c',
    'epoll_loop.c',
    'log.c',
    'server.c',
    'server_session.c',
    'socks5.c',
    'trojan_proto.c',
    'udp_packet.c',
)

# Include directories
inc_dirs = include_directories('.')

# Build trojan executable
trojan_exe = executable('trojan',
    sources,
    include_directories : inc_dirs,
    c_args : c_args,
    dependencies : [openssl_dep, threads_dep],
    install : true,
    install_dir : get_option('bindir')
)

# Install configuration examples
install_data('client.json.example',
    install_dir : get_option('datadir') / 'trojan' / 'examples',
    install_tag : 'doc'
)

install_data('server.json.example',
    install_dir : get_option('datadir') / 'trojan' / 'examples',
    install_tag : 'doc'
)

# Summary
summary({
    'Version': meson.project_version(),
    'Install prefix': get_option('prefix'),
    'Build type': get_option('buildtype'),
    'OpenSSL': openssl_dep.found(),
}, section: 'Configuration')
