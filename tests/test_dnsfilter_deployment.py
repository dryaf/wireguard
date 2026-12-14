"""Real Ansible file transactions with simulated Podman/systemd and real validation."""

import json
import os
from pathlib import Path
import pwd
import grp
import subprocess
import sys
import tempfile

import yaml
from test_dnsfilter import ROOT, templates


PLUGIN = '''
import json
from pathlib import Path
import subprocess
from ansible.plugins.action import ActionBase

class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        args = dict(self._task.args)
        operation = args.pop('operation')
        path = Path(task_vars['fixture_state'])
        state = json.loads(path.read_text())
        config = Path(task_vars['fixture_config'])
        unit = Path(task_vars['fixture_unit'])
        receipt = Path(task_vars['fixture_receipt'])
        state['events'].append([operation, args])
        result = {'changed': False}
        if operation == 'facts':
            services = {}
            if unit.exists():
                services['wireguard-dnsfilter.service'] = {
                    'state': 'running' if state['running'] else 'stopped',
                    'status': 'enabled' if state['enabled'] else 'disabled',
                }
            elif state.get('foreign_service'):
                services['wireguard-dnsfilter.service'] = state['foreign_service']
            result['ansible_facts'] = {'services': services}
        elif operation == 'service':
            if args.get('name') and not unit.exists():
                return dict(failed=True, msg='Unit not found')
            if 'enabled' in args:
                state['enabled'] = args['enabled']
            action = args.get('state')
            if action == 'stopped':
                state['running'] = False
                receipt.unlink(missing_ok=True)
            elif action == 'restarted' or (action == 'started' and not state['running']):
                previous = config.read_text() == state['previous_config']
                if previous and state.get('fail_rollback') and state['starts']:
                    result.update(failed=True, msg='Injected rollback start failure')
                else:
                    state['starts'] += 1
                    state['running'] = True
                    state['healthy'] = previous or not state.get('fail_candidate')
                    receipt.parent.mkdir(parents=True, exist_ok=True)
                    receipt.write_text(f"{state['starts']:064x}")
            result['status'] = {
                'ActiveState': 'active' if state['running'] and state['healthy'] else 'failed',
                'SubState': 'running' if state['running'] and state['healthy'] else 'failed',
            }
        elif operation == 'command':
            argv = args['argv']
            rc, stdout, stderr = 0, '', ''
            if argv[:2] == ['podman', 'build']:
                target = next(value.split('=', 1)[1] for value in argv if value.startswith('--iidfile='))
                Path(target).write_text('sha256:' + 'b' * 64)
            elif argv[:2] == ['podman', 'run']:
                if '-recoverLists' in argv:
                    assert '--network=host' in argv and argv[-2:] == ['refresh', 'hagezi-normal']
                    if state.get('fail_import'):
                        return dict(failed=True, msg='Offline list import failed')
                else:
                    assert '--network=none' in argv
                assert '--cap-drop=ALL' in argv
                mount = next(value for value in argv if value.startswith('--mount='))
                source = next(value[4:] for value in mount.split(',') if value.startswith('src='))
                checked = subprocess.run([task_vars['fixture_binary'], '-checkConfig', '-configFile', source], text=True, capture_output=True)
                rc, stdout, stderr = checked.returncode, checked.stdout, checked.stderr
            elif argv[:2] == ['podman', 'exec'] and argv[-2:] == ['-admin', 'list']:
                stdout = '[{"name":"wg-hagezi-doh","enabled":true}]'
            elif argv[:2] == ['podman', 'exec']:
                rc = 0 if state['healthy'] or state.get('foreign_dns') else 1
            elif argv[:2] == ['podman', 'ps']:
                stdout = 'c' * 64 if state.get('orphan') else ''
            elif argv[0] == 'ip':
                stdout = '[{"ifname":"wg0","addr_info":[{"local":"10.99.0.1"}]}]' if state.get('active_wg') else '[]'
            elif argv[0] == 'systemctl' and argv[1] == 'is-active':
                rc, stdout = 3, 'inactive'
            elif argv[0] == 'wg':
                stdout = 'peer 10.99.0.2/32'
            elif argv[0] == 'ss':
                if state.get('web_busy') and argv[-1] == 'sport = :18081':
                    stdout = 'LISTEN 0 128 0.0.0.0:18081 0.0.0.0:*'
                elif state.get('ports_in_use'):
                    stdout = 'udp UNCONN 0 0 0.0.0.0:1053 0.0.0.0:*'
            elif argv[0] in ('install', 'openssl', 'python3'):
                checked = subprocess.run(argv, cwd=args.get('chdir'), text=True, capture_output=True)
                rc, stdout, stderr = checked.returncode, checked.stdout, checked.stderr
            elif argv[0] == 'mkdir':
                created = subprocess.run(argv, text=True, capture_output=True)
                rc, stdout, stderr = created.returncode, created.stdout, created.stderr
            elif argv[0] == 'iptables':
                stdout = '-A PREROUTING -i wg0 -p udp --dport 53 -m comment --comment wireguard-manager:wg0 -j DNAT --to-destination 10.99.0.1:1053'
            elif argv[-1] == 'unprotect-dns':
                stdout = '{"ok": true, "changed": true}'
            elif argv[-1] == 'check-dns-egress':
                rc = 1 if state.get('missing_egress_rules') else 0
            else:
                raise AssertionError('Unexpected fixture command: ' + repr(argv))
            result.update(rc=rc, stdout=stdout, stderr=stderr, failed=rc != 0)
        elif operation == 'uri':
            result['status'] = 200 if state['running'] and state['healthy'] else -1
            if args['url'].endswith('/health'):
                result['content'] = 'OK' if result['status'] == 200 else ''
            elif result['status'] == 200:
                result['json'] = dict(requests_total=12, blocked_total=2, errors_total=0, cache_hits=3)
        elif operation != 'packages':
            raise AssertionError('Unexpected fixture action: ' + operation)
        path.write_text(json.dumps(state))
        return result
'''


def run_tests(binary, scenarios=None):
    scenarios = scenarios or ("guided", "guided_noop", "guided_rollback", "guided_bad_cert", "admin", "full_noop", "recovered", "resumed", "full", "failed_import", "web_busy", "success", "invalid_config", "failed_readiness", "foreign_dns", "first_install_failure",
                 "failed_vpn", "failed_rollback", "orphan_container", "foreign_service",
                 "stale_service_failure", "ports_in_use", "failed_vpn_rollback", "busy_deployment",
                 "preserve_policy", "update_ads", "update_noop", "update_invalid_config",
                 "update_failed_readiness", "update_failed_rollback", "update_check_mode",
                 "status", "status_failed", "status_missing")
    for scenario in scenarios:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / "dnsfilter"
            directory.mkdir()
            config = directory / "config.yml"
            unit = root / "units/wireguard-dnsfilter.service"
            unit.parent.mkdir()
            receipt = root / "run/container-id"
            deployment_lock = root / "setup.lock"
            if scenario == "busy_deployment":
                deployment_lock.mkdir()
            previous = templates().get_template("dnsfilter.yml.j2").render(dnsfilter_full=False, wireguard_address="10.99.0.1/24", dnsfilter_block_malware=False)
            guided = scenario.startswith('guided')
            management = guided or scenario.startswith(('update_', 'status'))
            if scenario == 'update_ads':
                previous = yaml.safe_load(previous)
                previous.pop('resolver_anti_ads')
                previous['whitelist'] = ['allowed.example']
                previous = yaml.safe_dump(previous)
            elif scenario == 'update_invalid_config':
                previous = yaml.safe_load(previous)
                previous.pop('resolver_anti_porn')
                previous = yaml.safe_dump(previous)
            existing_full = guided or scenario in ("admin", "full_noop", "recovered", "resumed")
            runtime = {}
            if existing_full:
                from dnsfilter import runtime as runtime_settings
                previous = templates().get_template("dnsfilter.yml.j2").render(wireguard_address="10.99.0.1/24")
                runtime = runtime_settings(yaml.safe_load(previous))
                (root / "state").mkdir(mode=0o700)
                (root / "state/dnsfilter.db").touch(mode=0o600)
                if guided:
                    live = root / 'live/admin.example.test'
                    live.mkdir(parents=True)
                    domain = "wrong.example.test" if scenario == "guided_bad_cert" else "admin.example.test"
                    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1",
                                    "-nodes", "-days", "1", "-subj", "/CN=" + domain, "-addext", "subjectAltName=DNS:" + domain,
                                    "-keyout", str(live / "privkey.pem"), "-out", str(live / "fullchain.pem")],
                                   check=True, capture_output=True)
                if scenario in ("guided_noop", "recovered", "resumed"):
                    from dnsfilter import setup_policy
                    original = yaml.safe_load(previous)
                    current = setup_policy(original, original, "10.99.0.2", "admin.example.test")
                    previous = yaml.safe_dump(current)
                    runtime = runtime_settings(current)
                if scenario in ("admin", "guided_rollback", "guided_noop", "recovered", "resumed"):
                    (directory / "admin").mkdir()
                    (directory / "admin").chmod(0o750)
                    for file in ("admin.hash", "admin.key", "admin.crt"):
                        credential = directory / "admin" / file
                        if scenario == "guided_noop" and file != "admin.hash":
                            credential.write_bytes((live / ("privkey.pem" if file == "admin.key" else "fullchain.pem")).read_bytes())
                        else:
                            credential.write_text("original " + file)
                        credential.chmod(0o640)
            config.write_text(previous)
            config.chmod(0o444 if management or existing_full else 0o600)
            unit.write_text(templates().get_template('wireguard-dnsfilter.service.j2').render(dnsfilter_image_id='sha256:' + 'a' * 64, dnsfilter_runtime_settings=runtime, dnsfilter_admin_ip="10.99.0.2") + '\n')
            unit.chmod(0o644)
            previous_unit = unit.read_bytes()
            state_path = root / "state.json"
            state = dict(active_wg=existing_full, web_busy=scenario == "web_busy", fail_import=scenario == "failed_import", running=True, healthy=True, enabled=True, starts=0, previous_config=previous, events=[],
                         fail_candidate=scenario in {"guided_rollback", "failed_readiness", "foreign_dns", "first_install_failure", "failed_rollback", "orphan_container", "stale_service_failure", "update_failed_readiness", "update_failed_rollback"},
                         foreign_dns=scenario == "foreign_dns", fail_rollback=scenario in {"failed_rollback", "failed_vpn_rollback", "update_failed_rollback"},
                         orphan=scenario == "orphan_container", ports_in_use=scenario == "ports_in_use")
            if scenario in {"full", "failed_import", "web_busy", "first_install_failure", "stale_service_failure", "ports_in_use", "foreign_service"}:
                config.unlink()
                unit.unlink()
                state.update(running=False, enabled=False)
            if scenario in ("recovered", "resumed"):
                if scenario == "resumed":
                    (directory / ".restore-config.yml").write_text(previous)
                    bootstrap = yaml.safe_load(previous)
                    bootstrap.pop("dashboard")
                    config.chmod(0o600)
                    config.write_text(yaml.safe_dump(bootstrap))
                    config.chmod(0o444)
                else:
                    unit.unlink()
                    state.update(running=False, enabled=False, active_wg=False)
                (root / "wg0.conf").write_text("[Peer]\nAllowedIPs = 10.99.0.2/32\n")
            if scenario == "foreign_service":
                state.update(running=True, enabled=True, foreign_service={"state": "running", "status": "enabled"})
            elif scenario == "stale_service_failure":
                state["foreign_service"] = {"state": "stopped", "status": "not-found"}
            elif scenario == 'status_missing':
                config.unlink()
                unit.unlink()
                state.update(running=False, enabled=False)
            elif scenario == 'status_failed':
                state.update(running=False, healthy=False, missing_egress_rules=True)
            if state['running']:
                receipt.parent.mkdir(parents=True, exist_ok=True)
                receipt.write_text('a' * 64)
            state_path.write_text(json.dumps(state))
            plugins = root / "plugins"
            plugins.mkdir()
            (plugins / "dnsfilter_fixture.py").write_text(PLUGIN)
            (root / "templates").mkdir()
            for name in ("dnsfilter.yml.j2", "wireguard-dnsfilter.service.j2"):
                (root / "templates" / name).write_text((ROOT / "templates" / name).read_text())
            if scenario == "invalid_config":
                (root / "templates/dnsfilter.yml.j2").write_text("listen_addr: 0.0.0.0:1053\nfilter_malware: true\n")
            (root / "Dockerfile").symlink_to(ROOT / "Dockerfile")
            tasks_dir = root / "roles/dnsfilter/tasks"
            tasks_dir.mkdir(parents=True)
            username = pwd.getpwuid(os.getuid()).pw_name
            groupname = grp.getgrgid(os.getgid()).gr_name

            def adapt(value):
                if isinstance(value, str):
                    return (value.replace("stat.uid == 65532", f"stat.uid == {os.getuid()}")
                            .replace("stat.uid == 0", f"stat.uid == {os.getuid()}")
                            .replace("stat.gid == 65532", f"stat.gid == {os.getgid()}")
                            .replace("/etc/letsencrypt/live/", str(root / "live") + "/")
                            .replace("stat.uid != 0", f"stat.uid != {os.getuid()}")
                            .replace("stat.gid != 65532", f"stat.gid != {os.getgid()}")
                            .replace("/var/lib/wireguard-dnsfilter", str(root / "state"))
                            .replace("/etc/wireguard-dnsfilter", str(directory))
                            .replace("/etc/wireguard/wg0.conf", str(root / "wg0.conf"))
                            .replace("/etc/systemd/system/wireguard-dnsfilter.service", str(unit))
                            .replace("/run/wireguard-dnsfilter/container-id", str(receipt))
                            .replace("/run/wireguard-dnsfilter-setup.lock", str(deployment_lock)))
                if isinstance(value, list):
                    return [adapt(item) for item in value]
                if not isinstance(value, dict):
                    return value
                result = {key: adapt(item) for key, item in value.items()}
                for module, operation in (("systemd_service", "service"), ("service_facts", "facts"), ("apt", "packages"), ("command", "command"), ("uri", "uri")):
                    key = "ansible.builtin." + module
                    if key in result:
                        result["dnsfilter_fixture"] = dict(result.pop(key) or {}, operation=operation)
                if result.get("owner") in ("root", "65532"):
                    result["owner"] = username
                if result.get("group") in ("root", "65532"):
                    result["group"] = groupname
                if "retries" in result:
                    result["retries"] = 0
                    result["delay"] = 0
                return result

            for source in (ROOT / "roles/dnsfilter/tasks").glob("*.yml"):
                if source.stem in {"renewal", "resolvers", "release"}:
                    continue
                data = yaml.safe_load(source.read_text())
                (tasks_dir / source.name).write_text(yaml.safe_dump(adapt(data), sort_keys=False))
            main_play = yaml.safe_load((ROOT / "wireguard_server_setup.yml").read_text())[0]
            combined = next(task for task in main_play["tasks"] if "block" in task)
            combined = adapt(combined)
            combined["block"][0] = ({"ansible.builtin.fail": {"msg": "Injected VPN failure"}} if scenario in {"failed_vpn", "failed_vpn_rollback"}
                                    else {"ansible.builtin.debug": {"msg": "Fixture VPN apply succeeded"}})
            variables = dict(ansible_connection="local", ansible_python_interpreter=sys.executable,
                             dnsfilter_enabled=True, dnsfilter_mode='lightweight', dnsfilter_block_malware=True, dnsfilter_block_porn=False,
                             wireguard_address="10.99.0.1/24", wireguard_setup_complete=False,
                             fixture_state=str(state_path), fixture_config=str(config), fixture_unit=str(unit),
                             fixture_receipt=str(receipt), fixture_binary=binary)
            if scenario in ("recovered", "resumed"):
                variables.update(wireguard_restore_target='localhost')
            if scenario == "admin":
                variables.update(dnsfilter_admin_peer="10.99.0.2", dnsfilter_admin_hostname="admin.example.test")
            if existing_full or scenario in ('full', 'failed_import', 'web_busy', 'preserve_policy'):
                variables.pop('dnsfilter_mode')
            if scenario == 'preserve_policy':
                variables.pop('dnsfilter_block_malware')
                variables.pop('dnsfilter_block_porn')
            playbook = root / "test.yml"
            if management:
                play = adapt(yaml.safe_load((ROOT / 'wireguard_dnsfilter.yml').read_text())[0])
                play.update(hosts='localhost', become=False)
                variables.update(dnsfilter_action='status' if scenario.startswith('status') else 'update',
                                 dnsfilter_category='malware' if scenario == 'update_noop' else ('porn' if scenario == 'update_invalid_config' else 'ads'),
                                 dnsfilter_value=scenario != 'update_noop')
                if guided:
                    hashed = subprocess.check_output([binary, "-hashPassword"], input=b"test-only-password\n").decode().strip()
                    variables.update(dnsfilter_action='admin-setup', dnsfilter_admin_target='localhost',
                                     dnsfilter_admin_source='certbot', dnsfilter_admin_peer="10.99.0.2",
                                     dnsfilter_admin_hostname="admin.example.test", dnsfilter_new_hash="" if scenario == "guided_noop" else hashed)
                play['vars'].update(variables)
            else:
                play = {"hosts": "localhost", "gather_facts": False, "vars": variables,
                        "tasks": [{"ansible.builtin.include_role": {"name": "dnsfilter"}}, combined]}
            playbook.write_text(yaml.safe_dump([play], sort_keys=False))
            extra = ['--check'] if scenario == 'update_check_mode' else []
            result = subprocess.run(["ansible-playbook", "-i", "localhost,", str(playbook), *extra], text=True, capture_output=True, timeout=90,
                                    env=dict(os.environ, ANSIBLE_ACTION_PLUGINS=str(plugins), ANSIBLE_FILTER_PLUGINS=str(ROOT / "filter_plugins")))
            output = result.stdout + result.stderr
            state = json.loads(state_path.read_text())
            successes = {'guided', 'guided_noop', 'admin', 'full_noop', 'recovered', 'resumed', 'full', 'success', 'preserve_policy', 'update_ads', 'update_noop', 'status', 'update_check_mode'}
            assert (result.returncode == 0) == (scenario in successes), output
            if guided:
                assert hashed not in output, output
                if scenario == "guided_noop":
                    assert (directory / "admin/admin.hash").read_text() == "original admin.hash"
                if scenario == "guided_rollback":
                    assert state['starts'] == 2, output
                    for file in ("admin.hash", "admin.key", "admin.crt"):
                        assert (directory / "admin" / file).read_text() == "original " + file, output
                if scenario == "guided_bad_cert":
                    assert state['starts'] == 0 and not (directory / "admin").exists(), output
                if scenario == "guided":
                    assert (directory / "admin/admin.hash").read_text().strip() == hashed
                    assert (directory / "admin/admin.key").read_bytes() == (live / "privkey.pem").read_bytes()
                    assert (directory / "admin/admin.key").stat().st_mode & 0o777 == 0o640
            if scenario in ("admin", "guided"):
                admin = yaml.safe_load(config.read_text())["dashboard"]["admin"]
                assert admin["allowed_clients"] == ["10.99.0.2/32"] and admin["enabled"]
                assert " --admin 10.99.0.2" in unit.read_text()
                assert state["starts"] == 1 and state["healthy"], output
            elif scenario in ("full_noop", "guided_noop"):
                assert config.read_text() == previous and unit.read_bytes() == previous_unit, output
                assert not state["starts"] and state["healthy"], output
                assert all("-recoverLists" not in event[1].get("argv", []) for event in state["events"])
            elif scenario in ("full", "recovered", "resumed"):
                if scenario in ("recovered", "resumed"):
                    assert " --admin 10.99.0.2" in unit.read_text()
                    assert all("-recoverLists" not in event[1].get("argv", []) for event in state["events"])
                policy = yaml.safe_load(config.read_text())
                assert policy["blocklists"]["mode"] == "hybrid" and policy["filter_ads"] is True
                assert policy["dashboard"]["listen_addr"] == "10.99.0.1:18081"
                assert "dst=/var/lib/dnsfilter" in unit.read_text()
                assert state["starts"] == (1 if scenario == "resumed" else 2) and state["healthy"], output
            elif scenario == "web_busy":
                assert not config.exists() and not unit.exists() and not state["starts"], output
                assert "Dashboard TCP port 18081 is already in use" in output, output
            elif scenario == "failed_import":
                assert not config.exists() and not unit.exists() and not state["starts"], output
                assert "check" in output.lower() and "Offline list import failed" in output, output
            elif scenario == "success":
                assert yaml.safe_load(config.read_text())["filter_malware"] is True
                assert state["running"] and state["healthy"]
            elif scenario == 'preserve_policy':
                assert yaml.safe_load(config.read_text())['filter_malware'] is False, output
            elif scenario == 'update_ads':
                policy = yaml.safe_load(config.read_text())
                assert policy['filter_ads'] is True and policy['filter_malware'] is False, output
                assert policy['whitelist'] == ['allowed.example'] and 'resolver_anti_ads' in policy, output
                assert unit.read_bytes() == previous_unit and state['starts'] == 1, output
            elif scenario in {'update_noop', 'status', 'status_failed', 'update_check_mode'}:
                assert config.read_text() == previous and unit.read_bytes() == previous_unit, output
                assert state['starts'] == 0, output
                if scenario in {'status', 'status_failed'}:
                    assert 'changed=0' in output, output
                    expected = 'unverified or inactive' if scenario == 'status_failed' else 'TCP/UDP 853'
                    assert 'vpn_encrypted_dns_restrictions' in output and expected in output, output
                if scenario == 'status_failed':
                    assert '"healthy": false' in output and 'unavailable' in output and 'make dnsfilter-logs' in output, output
                else:
                    assert '"healthy": true' in output and 'requests_total' in output, output
            elif scenario == 'status_missing':
                assert not config.exists() and not unit.exists(), output
                assert 'DNSFILTER=yes make vpn-server-setup' in output, output
            elif scenario in {"first_install_failure", "stale_service_failure", "ports_in_use"}:
                assert not config.exists() and not unit.exists(), output
                assert not state["running"] and not state["enabled"], output
            elif scenario == "foreign_service":
                assert not config.exists() and not unit.exists(), output
                assert state["running"] and state["enabled"], output
                assert not any(event[0] == "service" for event in state["events"]), output
            elif scenario == "orphan_container":
                assert not any(event[0] == "command" and event[1]["argv"][-1] == "unprotect-dns" for event in state["events"]), output
            else:
                assert config.read_text() == previous and unit.read_bytes() == previous_unit, output
                assert config.stat().st_mode & 0o777 == (0o444 if management else 0o600), output
                if scenario not in {"failed_rollback", "failed_vpn_rollback", "update_failed_rollback"}:
                    assert state["running"] and state["healthy"], output
            backups = list(directory.glob(".deploy-*/previous-config"))
            assert bool(backups) == (scenario in {"failed_rollback", "orphan_container", "failed_vpn_rollback", "update_failed_rollback"}), output
            assert deployment_lock.exists() == (bool(backups) or scenario == "busy_deployment"), output
            if backups:
                assert str(backups[0].parent) in output, output
            else:
                assert not list(directory.glob(".deploy-*")), output
            if management:
                assert not any(event[0] == 'packages' or event[1].get('argv', [])[:2] == ['podman', 'build'] for event in state['events']), output
            print(f"PASS: Ansible DNS deployment {scenario.replace('_', ' ')} (simulated runtime)")
