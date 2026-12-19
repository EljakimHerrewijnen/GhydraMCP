#!/usr/bin/env python3
"""Run real-Ghidra context isolation and launcher readiness in a disposable SDK copy."""
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time
import urllib.request
import zipfile

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--ghidra-home',required=True,type=Path)
p.add_argument('--java-home',required=True,type=Path)
p.add_argument('--poll-command-queue',action='store_true',help='fixture-only server administrative queue polling when host inotify quota is exhausted')
a=p.parse_args()
repo=Path(__file__).resolve().parents[1]
work=Path(tempfile.mkdtemp(prefix='ghydra-workbench-'))
print('Integration workspace:',work,flush=True)
sdk=work/'ghidra'
def copy(src,dst):
    try: os.link(src,dst)
    except OSError: shutil.copy2(src,dst)
shutil.copytree(a.ghidra_home,sdk,copy_function=copy,symlinks=True)
ext=sdk/'Ghidra/Extensions/GhydraMCP'
if ext.exists(): shutil.rmtree(ext)
(ext/'lib').mkdir(parents=True); (ext/'backend').mkdir()
for name,sub in [('GhydraMCP.jar','lib'),('GhydraMCP-backend.jar','backend')]:
    shutil.copy2(repo/'target'/name,ext/sub/name)
for name in ['extension.properties','Module.manifest']:
    shutil.copy2(repo/'target/classes'/name,ext/name)
cp=os.pathsep.join(str(x) for x in sdk.rglob('*.jar'))
checks=work/'checks';checks.mkdir()
subprocess.run([str(a.java_home/'bin/javac'),'--release','21','-proc:none','-cp',cp,'-d',str(checks),*map(str,(repo/'src/test/java/eu/starsong/ghidra/workbench').glob('*.java')),str(repo/'tests/java/eu/starsong/ghidra/workbench/RepositoryFixture.java')],check=True)
testhome=work/'home';testhome.mkdir()
env=dict(os.environ,JAVA_HOME=str(a.java_home),XDG_CONFIG_HOME=str(testhome/'config'),XDG_CACHE_HOME=str(testhome/'cache'))
import socket
java=[str(a.java_home/'bin/java'),'-Djava.awt.headless=true',f'-Duser.home={testhome}','-cp',str(checks)+os.pathsep+cp]
server_java=java
if a.poll_command_queue:
    polling=work/'polling';polling.mkdir()
    subprocess.run([str(a.java_home/'bin/javac'),'--release','21','-proc:none','-cp',cp,'-d',str(polling),str(repo/'tests/java/ghidra/server/CommandWatcher.java')],check=True)
    server_java=java[:-1]+[str(polling)+os.pathsep+java[-1]]
    print('Fixture adaptation: administrative queue polls; native authentication and repository/VCS implementations unchanged',flush=True)
repositories=work/'repositories';repositories.mkdir()
subprocess.run([*server_java,'eu.starsong.ghidra.workbench.RepositoryFixture',str(sdk),str(repositories)],check=True,timeout=60,env=env)
for candidate in range(24000,30000,3):
    sockets=[]
    try:
        for port in range(candidate,candidate+3):
            sock=socket.socket();sock.bind(('127.0.0.1',port));sockets.append(sock)
        server_port=candidate;break
    except OSError: pass
    finally:
        for sock in sockets:sock.close()
else:raise AssertionError('No free server fixture port triple')
with (work/'repository-server.log').open('w') as log:
    server=subprocess.Popen([*server_java,'ghidra.server.remote.GhidraServer','-ip','127.0.0.1','-i','127.0.0.1',f'-p{server_port}','-a0','-u','-e0',str(repositories)],stdout=log,stderr=subprocess.STDOUT,env=env)
    try:
        for attempt in range(240):
            if server.poll() is not None:raise AssertionError(f'Fixture server exited; see {log.name}')
            if 'Registered Ghidra Server.' in (work/'repository-server.log').read_text():break
            time.sleep(0.25)
        else:raise AssertionError('Fixture server readiness timed out')
        completed=subprocess.run([*java,'eu.starsong.ghidra.workbench.WorkbenchIntegration',str(sdk),str(work),str(server_port)],timeout=180,env=env)
        if completed.returncode:raise SystemExit(completed.returncode)
    finally:
        server.terminate();server.wait(timeout=20)
# Real production launch path, without any project or repository configured.
state=work/'daemon';state.mkdir(); token=state/'runtime.token';token.write_text(secrets.token_hex(32));token.chmod(0o600)
import socket
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
command=[str(sdk/'support/launch.sh'),'fg','jdk','GhydraWorkbench','1G',f'-Djava.awt.headless=true -Duser.home={testhome}','eu.starsong.ghidra.reload.HeadlessLauncher','--state-dir',str(state),'--token-file',str(token),'--port',str(port)]
identities=[]
for iteration in range(2):
    with (work/f'daemon-{iteration}.log').open('w') as log:
        process=subprocess.Popen(command,stdout=log,stderr=subprocess.STDOUT,env=env,start_new_session=True)
        try:
            for attempt in range(240):
                if process.poll() is not None: raise AssertionError(f'Launcher exited: {process.returncode}; see {log.name}')
                try:
                    with urllib.request.urlopen(f'http://127.0.0.1:{port}/workbench/status',timeout=1) as response: status=json.load(response)['result']
                    break
                except OSError: time.sleep(0.25)
            else: raise AssertionError('Launcher readiness timed out')
            assert status['mode']=='headless' and status['contextCount']==0
            identities.append(status)
        finally:
            import signal
            os.killpg(process.pid,signal.SIGTERM)
            process.wait(timeout=25)
            for attempt in range(100):
                try:
                    with socket.create_connection(('127.0.0.1',port),timeout=0.2): pass
                    time.sleep(0.1)
                except OSError: break
            else: raise AssertionError('Java listener did not stop after process-group termination')
assert identities[0]['instanceId']==identities[1]['instanceId']
assert identities[0]['generation']!=identities[1]['generation']
print('PASS: production headless launcher, empty startup, persistent identity and new generation after restart',flush=True)
