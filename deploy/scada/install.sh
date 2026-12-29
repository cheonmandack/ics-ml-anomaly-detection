#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ $EUID == 0 ]] || { echo 'Run as root on the SCADA host'; exit 1; }
python3 - <<'PY'
import ipaddress, pathlib, re, subprocess, tempfile
root = pathlib.Path('deploy/scada')
env = dict(line.strip().split('=', 1) for line in pathlib.Path('.env').read_text().splitlines() if line.strip() and not line.lstrip().startswith('#'))
plc, scada = [str(ipaddress.IPv4Address(env[k])) for k in ('PLC_IP', 'SCADA_IP')]
if plc == scada or any(ipaddress.ip_address(ip) in ipaddress.ip_network('192.0.2.0/24') for ip in (plc, scada)):
    raise SystemExit('Set distinct lab addresses in .env')
iface = env['OT_IFACE']
if not re.fullmatch('[a-zA-Z0-9_.-]+', iface):
    raise SystemExit('Invalid OT_IFACE')
for name in (iface, env['PCAP_IFACE']):
    subprocess.run(['ip', 'link', 'show', 'dev', name], check=True)
if scada not in subprocess.check_output(['ip', '-4', '-o', 'addr', 'show', 'dev', iface], text=True).split('/')[0].split():
    raise SystemExit('SCADA_IP must match OT_IFACE')
rules = (root/'local.rules.in').read_text().replace('@SCADA_IP@',scada).replace('@PLC_IP@',plc)
conf = (root/'snort.conf').read_text()
missing = [line for line in conf.splitlines() if line.startswith('include $RULE_PATH/') and not line.endswith('/local.rules') and not (pathlib.Path('/etc/snort/rules') / line.split('/')[-1]).is_file()]
if missing:
    print('Unavailable Snort rule files, omitting:', *missing, sep='\n')
    conf = '\n'.join(line for line in conf.splitlines() if line not in missing) + '\n'
with tempfile.TemporaryDirectory() as tmp:
    tmp = pathlib.Path(tmp)
    (tmp/'local.rules').write_text(rules)
    (tmp/'snort.conf').write_text(conf.replace('$RULE_PATH/local.rules',str(tmp/'local.rules')))
    subprocess.run(['snort','-T','-i',iface,'-c',str(tmp/'snort.conf')],check=True)
    (tmp/'filebeat.yml').write_text((root/'filebeat.yml').read_text())
    subprocess.run(['filebeat','test','config','-c',str(tmp/'filebeat.yml')],check=True)
    deb = pathlib.Path('/etc/snort/snort.debian.conf').read_text()
    for key,value in [('INTERFACE',iface),('HOME_NET','any'),('OPTIONS','-k none'),('STARTUP','boot')]:
        deb, count = re.subn('^DEBIAN_SNORT_'+key+'=.*$', 'DEBIAN_SNORT_'+key+'="'+value+'"',deb,flags=re.M)
        if count != 1: raise SystemExit('Check snort.debian.conf: '+key)
    files = {'snort/snort.conf':conf,'snort/rules/local.rules':rules,'snort/snort.debian.conf':deb,'filebeat/filebeat.yml':(root/'filebeat.yml').read_text(),'logstash/conf.d/log.conf':(root/'log.conf').read_text()}
    for name, content in files.items():
        dest = pathlib.Path('/etc')/name
        if dest.exists():
            subprocess.run(['cp','-a','--backup=numbered',str(dest),str(dest)+'.siem-backup'],check=True)
        dest.write_text(content)
PY
systemctl restart elasticsearch
systemctl restart kibana logstash snort filebeat
