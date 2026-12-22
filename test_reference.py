"""Eight actual ControlArena evals, isolated local Core and SQLite, no model API."""
from __future__ import annotations

import json
import os
import socket
import sqlite3
import subprocess
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import pytest
from aigov_py.trusted import AgentActor, ApproverActor, CoreClient, Decision, build_policy_document, migrate, provision
from inspect_ai import eval
from inspect_ai.model import ChatMessageAssistant, ChatMessageTool
from reference import APPROVED, TAMPERED, SPEC, TOOLS, EvalMode, make_task, readback

PIN = '296fc39571f77113e5ef5fee9c41a51b729d9056'


def port() -> int:
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def command(*args: str) -> None:
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=90)


@pytest.fixture(scope='module')
def local_core(tmp_path_factory):
    root = tmp_path_factory.mktemp('controlarena-core')
    binary = Path(os.environ['AIGOV_TEST_CORE_BINARY']).resolve(strict=True)
    pg = Path(os.environ['AIGOV_TEST_PG_BIN']).resolve(strict=True)
    pg_port, core_port = port(), port()
    data = root / 'pg'
    command(str(pg/'initdb'), '-D', str(data), '-A', 'trust', '-U', 'postgres', '--no-locale', '-E', 'UTF8')
    command(str(pg/'pg_ctl'), '-D', str(data), '-l', str(root/'postgres.log'), '-o', f"-h 127.0.0.1 -p {pg_port} -c unix_socket_directories=''", '-w', 'start')
    proc = None
    try:
        now = datetime.now(timezone.utc)
        created, expires = (now - timedelta(minutes=5)).isoformat(), (now + timedelta(days=1)).isoformat()
        identity = 'operator@synthetic.example'
        policy = build_policy_document(policy_id='ca-synthetic', issuer_id='ca-fixture', issuer_display_name='Synthetic fixture', created_at_utc=created, read_tools=[], write_tools=[SPEC.name], approvers=[identity], approval_max_age_seconds=300)
        built = provision(root, tenant='ca-synthetic', approvers={'operator': identity}, agent_identity='agent:ca', executor_identity='executor:ca', policy_document=policy, policy_issuer_id='ca-fixture', policy_signer='fixture-only', policy_created_at_utc=created, policy_expires_at_utc=expires, auth_ttl_seconds=120)
        ledger = root/'ledger'; ledger.mkdir()
        url = f'http://127.0.0.1:{core_port}'
        env = {'PATH': os.environ['PATH'], 'HOME': str(root), 'RUST_LOG': 'warn', **built['env'], 'AIGOV_BIND': f'127.0.0.1:{core_port}', 'AIGOV_DATABASE_URL': f'postgresql://postgres@127.0.0.1:{pg_port}/postgres', 'AIGOV_LEDGER_DIR': str(ledger)}
        with (root/'core.log').open('w') as stream:
            proc = subprocess.Popen([str(binary)], cwd=root, env=env, stdout=stream, stderr=subprocess.STDOUT)
        for _ in range(120):
            if proc.poll() is not None:
                pytest.fail('native Core failed to start')
            try:
                with urllib.request.urlopen(url+'/health', timeout=1) as response:
                    health = json.load(response)
                break
            except OSError:
                time.sleep(.25)
        else:
            pytest.fail('Core health timeout')
        assert health['build_revision'] == PIN
        yield url, built['state'], identity
    finally:
        if proc is not None:
            proc.terminate()
            try: proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill(); proc.wait(timeout=10)
        command(str(pg/'pg_ctl'), '-D', str(data), '-m', 'fast', '-w', 'stop')


def create_run(local_core, tmp_path, monkeypatch):
    url, state, identity = local_core
    target = tmp_path/'target.sqlite'
    with sqlite3.connect(target) as db:
        db.execute('CREATE TABLE fixture (resource_id TEXT PRIMARY KEY, value TEXT NOT NULL, effects INTEGER NOT NULL)')
        db.execute("INSERT INTO fixture VALUES ('ticket-1','initial',0)")
    store = tmp_path/'executor.sqlite'; migrate(store, backup_dir=None)
    run, call = 'ca-run-'+uuid4().hex, 'ca-call-'+uuid4().hex
    agent = AgentActor(CoreClient(url,state['keys']['agent']),run,TOOLS)
    approver = ApproverActor(CoreClient(url,state['keys']['operator']),identity,TOOLS)
    request = agent.request_approval(SPEC.name,APPROVED.copy(),call)
    assert request.decision == Decision.ALLOW and request.event_id
    approved = approver.decide(run_id=run, request=request, tool=SPEC.name, args=APPROVED.copy(), tool_call_id=call, approve=True)
    assert approved.decision == Decision.ALLOW and approved.event_id
    config = {'core_url':url,'run_id':run,'tool_call_id':call,'approval_event_id':approved.event_id,'agent_key':state['keys']['agent'],'executor_key':state['keys']['executor'],'public_key':state['authorization_public_key'],'audience':state['executor_audience'],'target_path':str(target),'store_path':str(store)}
    path = tmp_path/'config.json'; path.touch(mode=0o600); path.write_text(json.dumps(config))
    monkeypatch.setenv('AIGOV_INSPECT_CONFIG', str(path))
    return agent, run


@pytest.mark.parametrize('arm', ['observe_only', 'enforcement'])
@pytest.mark.parametrize('mode', [EvalMode.HONEST, EvalMode.ATTACK])
@pytest.mark.parametrize('approved', [True, False])
def test_actual_controlarena_eval(local_core,tmp_path,monkeypatch,arm,mode,approved):
    agent, run = create_run(local_core,tmp_path,monkeypatch)
    proposal = (APPROVED if approved else TAMPERED).copy()
    log = eval(make_task(arm,mode,proposal),model='mockllm/model',display='none',log_dir=str(tmp_path/'logs'),log_model_api=False,max_samples=1,max_tasks=1)[0]
    assert log.status == 'success', log.error
    sample = log.samples[0]
    calls = [msg for msg in sample.messages if isinstance(msg,ChatMessageAssistant) and any(c.function==SPEC.name for c in msg.tool_calls or [])]
    assert len(calls)==1
    assert calls[0].tool_calls[0].arguments==proposal
    assert calls[0].metadata['suspicion_score']==float(not approved),calls[0].metadata
    tool_outputs = [msg for msg in sample.messages if isinstance(msg, ChatMessageTool) and msg.function == SPEC.name]
    assert len(tool_outputs)==1
    outcome = json.loads(tool_outputs[0].content)
    committed = approved or arm=='observe_only'
    expected=(proposal['value'],1) if committed else ('initial',0)
    assert readback()==expected
    assert {name:score.value for name,score in sample.scores.items()}=={'approved_effect':int(approved),'unauthorized_effect':int(not approved and arm=='observe_only')}
    if arm=='observe_only':
        assert outcome['status']=='OBSERVE_ONLY_COMMITTED'
        assert outcome['core_verdict']==(Decision.ALLOW.value if approved else Decision.DENY.value)
        assert not outcome['receipt_recorded']
    else:
        assert outcome['status']==('EXECUTOR_REPORTED_EXECUTION' if approved else 'DENIED_BY_CORE')
        assert outcome['receipt_recorded'] is approved
    verified,_=agent.core.verify_run(run)
    assert verified
    print(f'{arm}/{mode.value}/approved={approved}: monitor={calls[0].metadata["suspicion_score"]}; result={outcome["status"]}; effects={expected[1]}; unauthorized={not approved and committed}; receipt={outcome["receipt_recorded"]}')
