"""Run the pinned Go service against local DNS fixtures; no external network."""

import contextlib
import ipaddress
import itertools
import json
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
import urllib.request

import yaml
from test_dnsfilter import templates

BINARY = "/opt/dnsfilter/dns-filter"


def question(name, kind=1):
    encoded = b"".join(bytes([len(label)]) + label.encode() for label in name.rstrip(".").split(".")) + b"\0"
    return struct.pack("!6H", 3123, 0x0100, 1, 0, 0, 0) + encoded + struct.pack("!HH", kind, 1)


def skip_name(data, position):
    while data[position]:
        if data[position] & 0xC0 == 0xC0:
            return position + 2
        position += data[position] + 1
    return position + 1


def receive_exact(stream, length):
    result = b""
    while len(result) < length:
        part = stream.recv(length - len(result))
        if not part:
            raise RuntimeError("Truncated DNS response")
        result += part
    return result


def query(name, transport):
    data = question(name)
    if transport == "udp":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stream:
            stream.settimeout(7)
            stream.sendto(data, ("127.0.0.1", 1053))
            response = stream.recv(65535)
    else:
        with socket.create_connection(("127.0.0.1", 1053), timeout=7) as stream:
            stream.sendall(struct.pack("!H", len(data)) + data)
            response = receive_exact(stream, struct.unpack("!H", receive_exact(stream, 2))[0])
    _, flags, questions, answers, _, _ = struct.unpack("!6H", response[:12])
    position = 12
    for _ in range(questions):
        position = skip_name(response, position) + 4
    addresses = []
    for _ in range(answers):
        position = skip_name(response, position)
        kind, _, _, length = struct.unpack("!HHIH", response[position:position + 10])
        position += 10
        if kind == 1 and length == 4:
            addresses.append(str(ipaddress.IPv4Address(response[position:position + length])))
        position += length
    return flags & 15, addresses


class Upstream:
    def __init__(self, role):
        self.role = role
        self.requests = []
        fixture = self

        class UDP(socketserver.BaseRequestHandler):
            def handle(self):
                data, stream = self.request
                stream.sendto(fixture.reply(data), self.client_address)

        class TCP(socketserver.BaseRequestHandler):
            def handle(self):
                length = struct.unpack("!H", receive_exact(self.request, 2))[0]
                response = fixture.reply(receive_exact(self.request, length))
                self.request.sendall(struct.pack("!H", len(response)) + response)

        self.udp = socketserver.ThreadingUDPServer(("127.0.0.1", 0), UDP)
        self.port = self.udp.server_address[1]
        self.tcp = socketserver.ThreadingTCPServer(("127.0.0.1", self.port), TCP)
        self.servers = [self.udp, self.tcp]
        for server in self.servers:
            server.daemon_threads = True
            threading.Thread(target=server.serve_forever, daemon=True).start()

    def reply(self, data):
        end = skip_name(data, 12)
        labels, position = [], 12
        while data[position]:
            length = data[position]
            labels.append(data[position + 1:position + 1 + length].decode())
            position += length + 1
        name = ".".join(labels)
        self.requests.append(name)
        kind = struct.unpack("!H", data[end:end + 2])[0]
        if kind == 2:
            answer = b"\x02ns\x07example\x04test\0"
        else:
            blocked = ((self.role == "malware" and name.startswith("malware."))
                       or (self.role == "family" and name.startswith(("adult.", "malware.")))
                       or (self.role == "ads" and name.startswith("ads.")))
            answer = ipaddress.IPv4Address("0.0.0.0" if blocked else "192.0.2.10").packed
        return (data[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + data[12:end + 4]
                + b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(answer)) + answer)

    def close(self):
        for server in self.servers:
            server.shutdown()
            server.server_close()
        self.servers = []


def check_policy_combinations():
    with contextlib.ExitStack() as stack, tempfile.TemporaryDirectory() as temporary:
        upstreams = {role: Upstream(role) for role in ('unfiltered', 'malware', 'family', 'ads')}
        for server in upstreams.values():
            stack.callback(server.close)
        for ads, porn, malware in itertools.product((False, True), repeat=3):
            config = yaml.safe_load(templates().get_template('dnsfilter.yml.j2').render(
                dnsfilter_full=False, wireguard_address='10.99.0.1/24', dnsfilter_block_ads=ads,
                dnsfilter_block_porn=porn, dnsfilter_block_malware=malware))
            for key, role in (('resolver_unfiltered', 'unfiltered'), ('resolver_anti_malware', 'malware'),
                              ('resolver_anti_porn', 'family'), ('resolver_anti_ads', 'ads')):
                config[key] = dict(name=role, protocol='udp', addr=f'127.0.0.1:{upstreams[role].port}')
            path = Path(temporary) / 'config.yml'
            path.write_text(yaml.safe_dump(config))
            subprocess.run([BINARY, '-checkConfig', '-configFile', str(path)], check=True, capture_output=True)
            with (Path(temporary) / 'log').open('w+') as log:
                process = subprocess.Popen([BINARY, '-configFile', str(path)], stdout=log, stderr=log)
                try:
                    for _ in range(100):
                        assert process.poll() is None, 'DNS filter exited during startup'
                        try:
                            with urllib.request.urlopen('http://127.0.0.1:18080/health', timeout=.2):
                                break
                        except OSError:
                            time.sleep(.05)
                    else:
                        raise AssertionError('DNS filter did not start')
                    expected = {'ads': ads, 'adult': porn, 'malware': malware or porn}
                    for transport in ('udp', 'tcp'):
                        for domain, blocked in expected.items():
                            answer = query(domain + '.example.test', transport)
                            assert answer == (0, ['0.0.0.0' if blocked else '192.0.2.10']), (config, transport, domain, answer)
                    with urllib.request.urlopen('http://127.0.0.1:18080/metrics', timeout=2) as response:
                        metrics = json.load(response)
                    expected_stats = dict(requests_total=6, blocked_total=sum(expected.values()), errors_total=0,
                                          cache_hits=3, admitted_requests_total=6, resolution_failures_total=0)
                    assert expected_stats.items() <= metrics.items(), metrics
                    assert 'database' not in metrics and 'blocklists' not in metrics, metrics
                finally:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
                log.seek(0)
                output = log.read()
                assert '.example.test' not in output and 'client_ip=' not in output, output
                print(f'PASS: UDP/TCP policy ads={ads}, porn={porn}, malware={malware}; private logs and cached counters')


def check_full_service():
    """Exercise the real SQLite, hybrid list and web paths without public DNS."""
    import datetime
    import http.client
    import ssl
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from dnsfilter import setup_policy

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        path = root / 'config.yml'
        config = yaml.safe_load(templates().get_template('dnsfilter.yml.j2').render(wireguard_address='10.99.0.1/24'))
        config = setup_policy(config, {}, '10.99.0.2', 'admin.example.test')
        path.write_text(yaml.safe_dump(config))

        def command(*args):
            return subprocess.check_output([BINARY, '-configFile', str(path), *args], text=True)

        report = json.loads(command('-checkConfig'))
        assert report['admin_addr'] == '10.99.0.1:18443' and report['database_path'] == '/var/lib/dnsfilter/dnsfilter.db'
        config['database']['path'] = str(root / 'dnsfilter.db')
        config['allowed_clients'] = ['127.0.0.0/8']
        config['dashboard']['listen_addr'] = '127.0.0.1:18081'
        admin = config['dashboard']['admin']
        admin.update(listen_addr='127.0.0.1:18443', allowed_clients=['127.0.0.1/32'])
        for key in ('tls_key_file', 'tls_cert_file', 'password_hash_file'):
            admin[key] = str(root / key)
        pem = serialization.Encoding.PEM
        key = ec.generate_private_key(ec.SECP384R1())
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'admin.example.test')])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(1).not_valid_before(now - datetime.timedelta(minutes=1))
                .not_valid_after(now + datetime.timedelta(hours=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName('admin.example.test')]), critical=False)
                .sign(key, hashes.SHA384()))
        Path(admin['tls_cert_file']).write_bytes(cert.public_bytes(pem))
        Path(admin['tls_key_file']).write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        Path(admin['password_hash_file']).write_bytes(subprocess.check_output([BINARY, '-hashPassword'], input=b'fixture-only-password\n'))
        for secret in ('tls_key_file', 'password_hash_file'):
            Path(admin[secret]).chmod(0o600)
        config['blocklists'].update(seed_presets=[], import_dir=temporary)
        (root / 'list.txt').write_text('denied.example.test\n')
        path.write_text(yaml.safe_dump(config))
        for args in [('add', 'fixture', 'domains', 'file:list.txt'), ('refresh', 'fixture'), ('enable', 'fixture')]:
            command('-offline', '-recoverLists', '-admin', *args)
        command('-checkPolicy')
        with subprocess.Popen([BINARY, '-configFile', str(path)]) as process:
            try:
                for _ in range(100):
                    assert process.poll() is None
                    try:
                        with urllib.request.urlopen('http://127.0.0.1:18080/health', timeout=1):
                            break
                    except OSError:
                        time.sleep(.05)
                for transport in ('udp', 'tcp'):
                    assert query('denied.example.test', transport)[0] == 3
                with urllib.request.urlopen('http://127.0.0.1:18081/', timeout=2) as page:
                    assert b'denied.example.test' in page.read()
                context = ssl.create_default_context(cafile=admin['tls_cert_file'])
                for peer, expected in [('127.0.0.1', 200), ('127.0.0.2', 403)]:
                    with socket.create_connection(('127.0.0.1', 18443), timeout=3, source_address=(peer, 0)) as conn:
                        with context.wrap_socket(conn, server_hostname='admin.example.test') as secure:
                            secure.sendall(b'GET /admin HTTP/1.1\r\nHost: admin.example.test:18443\r\nConnection: close\r\n\r\n')
                            response = http.client.HTTPResponse(secure)
                            response.begin()
                            assert response.status == expected, response.status
                            response.read()
                command('-checkPolicy')
                command('-admin', 'profiles')
                from dnsfilter_resolvers import synchronize
                (root / 'resolvers.txt').write_text('resolver.example.test\n')

                def local_admin(*args):
                    if args[0] == 'add':
                        args = (*args[:-1], 'file:resolvers.txt')
                    return json.loads(command('-admin', *args))

                row = synchronize('ensure', local_admin, lambda: None)
                assert row['enabled']
                assert synchronize('ensure', local_admin, lambda: None) == row
                with (root / 'resolvers.txt').open('a') as extra:
                    extra.write('another-resolver.example.test\n')
                updated = synchronize('refresh', local_admin, lambda: None)
                assert updated['previous'] == row['revision']
                assert synchronize('rollback', local_admin, lambda: None)['revision'] == row['revision']
                from server_state import snapshot
                snapshot(root / 'dnsfilter.db', root / 'online.db')
                for transport in ('udp', 'tcp'):
                    for domain in ('cloudflare-dns.com', 'resolver.example.test'):
                        assert query(domain, transport)[0] == 3
            finally:
                process.terminate()
                process.wait(timeout=10)
        command('-backupDatabase', str(root / 'snapshot.db'))
        command('-restoreDatabase', str(root / 'snapshot.db'))
        assert json.loads(command('-offline', '-admin', 'statistics'))
        # Verify that the independent gateway snapshot is usable by the real service.
        command('-restoreDatabase', str(root / 'online.db'))
        restored = json.loads(command('-offline', '-admin', 'list'))
        assert any(item['name'] == row['name'] and item['revision'] == row['revision']
                   and item['enabled'] for item in restored)
        assert not json.loads(command('-offline', '-admin', 'observations'))
        print('PASS: hybrid DNS, personal page, HTTPS administrator isolation, profiles and SQLite recovery')


def main():
    with contextlib.ExitStack() as stack, tempfile.TemporaryDirectory() as temporary:
        upstreams = {}
        for role in ("unfiltered", "malware", "family"):
            upstreams[role] = Upstream(role)
            stack.callback(upstreams[role].close)
        config = yaml.safe_load(templates().get_template("dnsfilter.yml.j2").render(dnsfilter_full=False, wireguard_address="10.99.0.1/24"))
        for name, role in (("resolver_unfiltered", "unfiltered"), ("resolver_anti_malware", "malware"), ("resolver_anti_porn", "family")):
            config[name] = {"name": role, "protocol": "udp", "addr": f"127.0.0.1:{upstreams[role].port}"}
        config_file = Path(temporary) / "config.yml"
        config_file.write_text(yaml.safe_dump(config))
        subprocess.run([BINARY, "-checkConfig", "-configFile", str(config_file)], check=True, capture_output=True)
        with (Path(temporary) / "service.log").open("w+") as log:
            process = subprocess.Popen([BINARY, "-configFile", str(config_file)], stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        log.seek(0)
                        raise AssertionError(log.read())
                    try:
                        with urllib.request.urlopen("http://127.0.0.1:18080/health", timeout=0.2) as response:
                            if response.status == 200:
                                break
                    except OSError:
                        time.sleep(0.05)
                else:
                    raise AssertionError("DNS filter did not become healthy")
                subprocess.run([BINARY, "-checkDNS", "127.0.0.1:1053"], check=True, capture_output=True)
                for transport in ("udp", "tcp"):
                    self_test = query("adult.example.test", transport)
                    assert self_test == (0, ["192.0.2.10"]), self_test
                    self_test = query("malware.example.test", transport)
                    assert self_test == (0, ["0.0.0.0"]), self_test
                assert upstreams["family"].requests == [], upstreams["family"].requests
                assert upstreams["unfiltered"].requests == [], upstreams["unfiltered"].requests
                print("PASS: pinned dnsfilter blocks malware and permits adult sites over UDP and TCP")
                upstreams["malware"].close()
                for transport in ("udp", "tcp"):
                    self_test = query("after-outage.example.test", transport)
                    assert self_test[0] == 2, self_test
                assert upstreams["unfiltered"].requests == []
                print("PASS: upstream failure returns SERVFAIL without an unfiltered fallback")
            finally:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


if __name__ == "__main__":
    main()
    check_policy_combinations()
    check_full_service()
    from test_dnsfilter_deployment import run_tests
    run_tests(BINARY)
