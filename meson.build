project('trojan', 'c',
    version : files('VERSION'),
    meson_version : '>=0.60.0',
    license : 'GPL-3.0-only',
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
    '-fstack-protector-strong', '-Wformat=2', '-Werror=format-security',
    '-DTROJAN_VERSION="' + meson.project_version() + '"'
]

link_args = ['-Wl,-z,relro,-z,now,-z,noexecstack']
if get_option('optimization') != '0' and not ' '.join(get_option('c_args')).contains('FORTIFY_SOURCE')
    c_args += ['-D_FORTIFY_SOURCE=2']
endif

# Dependencies
openssl_dep = dependency('openssl', version : '>=1.1.0')
threads_dep = dependency('threads')

# Source files
sources = import('fs').read('sources.txt').strip().split()

# Include directories
inc_dirs = include_directories('.')

# Build trojan executable
trojan_exe = executable('trojan',
    sources,
    include_directories : inc_dirs,
    pie : true,
    c_args : c_args,
    link_args : link_args,
    dependencies : [openssl_dep, threads_dep],
    install : true,
    install_dir : get_option('bindir')
)

ctl_exe = executable('trojan-ctl', 'ctl.c', 'control_client.c',
    pie : true,
    c_args : c_args,
    link_args : link_args,
    install : true,
    install_dir : get_option('bindir')
)

mux_frame_test = executable('test-mux-frame', 'mux_frame.c', 'tests/mux_frame.c',
    include_directories : inc_dirs, pie : true, c_args : c_args, link_args : link_args)
test('Mux v1 frame codec and fragmented input', mux_frame_test)

mux_stream_test = executable('test-mux-stream', 'mux.c', 'mux_frame.c', 'mux_stream.c', 'tests/mux_stream.c',
    include_directories : inc_dirs, pie : true, c_args : c_args,
    link_args : link_args + ['-Wl,--wrap=malloc,--wrap=calloc'])
test('Mux stream states, independent queues and reclamation', mux_stream_test)

test('client config', trojan_exe, args : ['-t', '-c', files('client.json.example')[0]])
python = find_program('python3', required : get_option('web'))
if get_option('web')
    assets = custom_target('web_assets', input : ['web/index.html', 'web/style.css', 'web/app.js'],
        output : 'web_assets.h', command : [python, files('web/embed.py'), '@OUTPUT@', '@INPUT@'])
    web_exe = executable('trojan-web', 'web.c', 'web_auth.c', 'control_client.c', assets,
        pie : true, c_args : c_args, link_args : link_args,
        dependencies : [dependency('libmicrohttpd', version : '>=0.9.71'), dependency('libcrypto'), threads_dep],
        install : true)
    test('Local WebUI', python, args : ['-B', files('tests/web.py')[0], trojan_exe, web_exe])
    test('WebUI one-time login and managed launch', python,
        args : ['-B', files('tests/web_login.py')[0], trojan_exe, web_exe])
endif
if python.found() and find_program('openssl', required : false).found()
    test('Config, TLS and resource limits', python,
        args : ['-B', files('tests/security.py')[0], trojan_exe])
    test('Mux activation, ALPN and standard traffic isolation', python,
        args : ['-B', files('tests/mux_config.py')[0], trojan_exe])
    test('Standard TCP, UDP and mux on one listener', python,
        args : ['-B', files('tests/mux_coexist.py')[0], trojan_exe], timeout : 60)
    test('Mux outages, sibling isolation and heartbeat recovery', python,
        args : ['-B', files('tests/mux_outage.py')[0], trojan_exe], timeout : 60)
    executable('test-mux-profile', 'tests/mux_profile.c',
        objects : trojan_exe.extract_all_objects(recursive : true),
        include_directories : inc_dirs, pie : true, c_args : c_args,
        link_args : link_args + ['-Wl,--wrap=epoll_loop_run,--wrap=epoll_wait,--wrap=malloc,--wrap=calloc,--wrap=free',
                                '-Wl,--wrap=send,--wrap=recv,--wrap=SSL_read,--wrap=SSL_write,--wrap=mux_frame_encode'],
        dependencies : [openssl_dep, threads_dep], build_by_default : false)
    mux_transport_test = executable('test-mux-transport',
        'tests/mux_transport.c', 'tests/mock_dns.c', objects : trojan_exe.extract_all_objects(recursive : true),
        include_directories : inc_dirs, pie : true, c_args : c_args,
        link_args : link_args + ['-Wl,--wrap=epoll_loop_run,--wrap=getaddrinfo,--wrap=connect,--wrap=epoll_ctl,--wrap=pthread_create,--wrap=pthread_join'],
        dependencies : [openssl_dep, threads_dep], build_by_default : false)
    test('Mux physical TLS transports, admission and health', python,
        args : ['-B', files('tests/mux_transport.py')[0], mux_transport_test], timeout : 60)
    test('Mux client SOCKS admission, forwarding and independent shutdown', python,
        args : ['-B', files('tests/mux_client.py')[0], mux_transport_test], timeout : 60)
    test('Mux server target dialing, limits and end-to-end forwarding', python,
        args : ['-B', files('tests/mux_server.py')[0], mux_transport_test], timeout : 60)
    test('Mux credit, fair scheduling, backpressure and admission budget', python,
        args : ['-B', files('tests/mux_flow.py')[0], mux_transport_test], timeout : 60)
    test('Mux GOAWAY, backoff, reload and graceful shutdown', python,
        args : ['-B', files('tests/mux_recovery.py')[0], mux_transport_test], timeout : 60)
    test('TLS policy, certificate dates and negotiation', python,
        args : ['-B', files('tests/tls_policy.py')[0], trojan_exe] +
            (openssl_dep.version().version_compare('>=3.0') ? ['--require-groups'] : []))
    test('Separate server certificate chain', python,
        args : ['-B', files('tests/chain.py')[0], trojan_exe])
    test('Live reload and runtime stats', python,
        args : ['-B', files('tests/reload.py')[0], trojan_exe])
    test('Local management socket', python,
        args : ['-B', files('tests/control.py')[0], trojan_exe])
    test('Local management CLI', python,
        args : ['-B', files('tests/ctl.py')[0], trojan_exe, ctl_exe])
    test('TLS session resumption', python,
        args : ['-B', files('tests/resumption.py')[0], trojan_exe])
    test('Single-use TLS preconnections', python,
        args : ['-B', files('tests/preconnect.py')[0], trojan_exe])
    tfo_test = executable('test-tfo', 'tests/mock_tfo.c',
        objects : trojan_exe.extract_all_objects(recursive : true),
        pie : true,
        c_args : c_args,
        link_args : link_args + ['-Wl,--wrap=setsockopt,--wrap=connect'],
        dependencies : [openssl_dep, threads_dep],
        build_by_default : false)
    test('TCP Fast Open and ClientHello only', python,
        args : ['-B', files('tests/tfo.py')[0], trojan_exe, tfo_test])
    loopback = files('tests/loopback.py')[0]
    test('TCP loopback', python, args : [loopback, trojan_exe])
    test('UDP loopback and framing', python, args : [loopback, trojan_exe, '--udp'])
    dns_test = executable('test-dns', 'tests/mock_dns.c',
        objects : trojan_exe.extract_all_objects(recursive : true),
        pie : true,
        c_args : c_args,
        link_args : link_args + ['-Wl,--wrap=getaddrinfo,--wrap=connect,--wrap=epoll_ctl,--wrap=pthread_create,--wrap=pthread_join'],
        dependencies : [openssl_dep, threads_dep],
        build_by_default : false)
    test('DNS retry, cache and timeout', python, args : [loopback, dns_test, '--dns'])
    test('Shared DNS queries and independent waiters', python,
        args : ['-B', files('tests/dns_merge.py')[0], dns_test])
    test('DNS LRU and negative caching', python,
        args : ['-B', files('tests/dns_cache.py')[0], dns_test])
    test('DNS worker count, startup rollback and queue limits', python,
        args : ['-B', files('tests/dns_workers.py')[0], dns_test])
    test('Outbound dial deadline across DNS, TCP retries and TLS', python,
        args : ['-B', files('tests/dial_timeout.py')[0], dns_test])
    test('Happy Eyeballs dual-stack TCP scheduling', python,
        args : ['-B', files('tests/happy_eyeballs.py')[0], dns_test])
    test('DNS and outbound dial metrics via CLI', python,
        args : ['-B', files('tests/dial_metrics.py')[0], dns_test, ctl_exe])
endif

install_data('LICENSE', 'THIRD_PARTY_NOTICES',
    install_dir : get_option('datadir') / 'licenses' / 'trojan-c')

# Install configuration examples
install_data('client.json.example',
    install_dir : get_option('datadir') / 'trojan' / 'examples',
    install_tag : 'doc'
)

install_data('server.json.example',
    install_dir : get_option('datadir') / 'trojan' / 'examples',
    install_tag : 'doc'
)

if get_option('systemd')
    unit = configuration_data()
    unit.set('BINDIR', get_option('prefix') / get_option('bindir'))
    configure_file(input : 'systemd/trojan-c@.service.in', output : 'trojan-c@.service',
        configuration : unit, install_dir : 'lib/systemd/system')
endif

# Summary
summary({
    'Version': meson.project_version(),
    'Install prefix': get_option('prefix'),
    'Build type': get_option('buildtype'),
    'OpenSSL': openssl_dep.found(),
    'Systemd units': get_option('systemd'),
    'Local WebUI': get_option('web'),
}, section: 'Configuration')
