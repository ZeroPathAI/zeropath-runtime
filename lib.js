const childProcess = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const util = require('node:util');

const TITLE = 'ZeroPath runtime monitoring';
const STEP_SUCCEEDED = 0;
const STEP_FAILED = 1;
const CAPTURED_TRAFFIC = [
  'udp port 53',
  '(tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0)',
  '(tcp[((tcp[12:1] & 0xf0) >> 2):1] = 0x16)',
].join(' or ');
const CAPTURE_FILTER = `(${CAPTURED_TRAFFIC}) and not net 127.0.0.0/8 and not host ::1`;
const NO_CAPTURE = '-';
const REGISTRATION_TIMEOUT_MS = 5000;
const RECORDER_START_WAIT_MS = 2000;
const UPLOAD_TIMEOUT_MS = 15000;
const UPLOAD_ATTEMPTS = 2;
const REPORT_TIMEOUT_MS = 60000;
const RECORDER_STOP_WAIT_MS = 5000;
const RECORDER_POLL_MS = 100;
const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1']);
const REGISTRATION_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const REGISTRATION_KEY = /^[\x21-\x7e]+$/;
const NOT_RECORDED_REASONS = new Map([
  ['busy', 'ZeroPath is busy'],
  ['limit', 'this run reached its limit'],
  ['not_started', 'GitHub does not show this job as running'],
  ['no_connection', 'ZeroPath has no GitHub connection for this repository'],
]);
const RECORDER_DID_NOT_START = 'Not recording the network for this job: the network recorder did not start.';
const REQUIRED_VARIABLES = [
  'GITHUB_REPOSITORY_ID',
  'GITHUB_RUN_ID',
  'GITHUB_RUN_ATTEMPT',
  'INPUT_JOB-ID',
  'RUNNER_TEMP',
  'GITHUB_STATE',
  'GITHUB_STEP_SUMMARY',
  'GITHUB_WORKSPACE',
];

class NotRecorded extends Error {}

function escapeMessage(message) {
  return message.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

function annotation(level, message) {
  return `::${level} title=${TITLE}::${escapeMessage(message)}`;
}

function maskCommand(secret) {
  return `::add-mask::${escapeMessage(secret)}`;
}

function describe(error) {
  const reason = error instanceof Error ? error.message : String(error);
  return error?.cause ? `${reason}: ${describe(error.cause)}` : reason;
}

async function neverFailTheJob(deps, failure, work) {
  try {
    await work();
  } catch (error) {
    deps.out(
      error instanceof NotRecorded
        ? annotation('notice', error.message)
        : annotation('warning', `${failure}: ${describe(error)}`),
    );
  }
  return STEP_SUCCEEDED;
}

function acceptedUrl(text) {
  if (!URL.canParse(text)) {
    return null;
  }
  const url = new URL(text);
  const plainLocal = url.protocol === 'http:' && LOCAL_HOSTS.has(url.hostname);
  return url.protocol === 'https:' || plainLocal ? url : null;
}

function serverBase(text) {
  const url = acceptedUrl(text);
  if (!url) {
    throw new NotRecorded(
      'The zeropath-url input must be an https URL (http is accepted only for localhost), so this job is not recorded.',
    );
  }
  return url.origin + url.pathname.replace(/\/+$/, '');
}

function requireSupportedRunner(deps) {
  const { RUNNER_OS, RUNNER_ENVIRONMENT } = deps.env;
  if (RUNNER_OS !== 'Linux' || RUNNER_ENVIRONMENT !== 'github-hosted') {
    throw new NotRecorded(
      'ZeroPath runtime monitoring records jobs on GitHub-hosted Linux runners only, so this job is not recorded.',
    );
  }
  if (deps.fs.existsSync('/.dockerenv')) {
    throw new NotRecorded(
      'ZeroPath runtime monitoring cannot record a job that runs in a container, so this job is not recorded.',
    );
  }
}

function requireVariables(env) {
  const missing = REQUIRED_VARIABLES.filter((name) => !env[name]);
  if (missing.length > 0) {
    throw new NotRecorded(`This job is not recorded because the runner did not provide: ${missing.join(', ')}.`);
  }
}

function matches(pattern, value) {
  return typeof value === 'string' && pattern.test(value);
}

function notRecording(reason) {
  return new NotRecorded(`Not recording this job: ${reason}.`);
}

function parseRegistration(body) {
  if (body?.state === 'not_monitored') {
    return null;
  }
  if (body?.state === 'not_recorded' && NOT_RECORDED_REASONS.has(body.reason)) {
    throw notRecording(NOT_RECORDED_REASONS.get(body.reason));
  }
  if (body?.state === 'monitored' && matches(REGISTRATION_ID, body.id) && matches(REGISTRATION_KEY, body.key)) {
    return { id: body.id, key: body.key };
  }
  throw new Error('the registration answer was not understood');
}

async function register(deps, base, job) {
  try {
    const response = await deps.fetch(`${base}/api/cicd/runtime/jobs`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(job),
      signal: deps.timeout(REGISTRATION_TIMEOUT_MS),
    });
    if (!response.ok) {
      throw new Error(`ZeroPath answered ${response.status}`);
    }
    return parseRegistration(await response.json());
  } catch (error) {
    if (error instanceof NotRecorded) {
      throw error;
    }
    throw new NotRecorded(`ZeroPath could not register this job (${describe(error)}), so it is not recorded.`);
  }
}

function saveState(deps, entries) {
  const lines = Object.entries(entries).map(([name, value]) => {
    if (/[\r\n]/.test(value)) {
      throw new Error(`the saved ${name} contains a line break`);
    }
    return `${name}=${value}\n`;
  });
  deps.fs.appendFileSync(deps.env.GITHUB_STATE, lines.join(''));
}

function launchRecorder(deps, capture) {
  let recorder;
  try {
    recorder = deps.spawn(
      'sudo',
      ['-n', 'tcpdump', '--immediate-mode', '-i', 'any', '-U', '-n', '-w', capture, CAPTURE_FILTER],
      { detached: true, stdio: 'ignore' },
    );
  } catch {
    return { pid: undefined, ended: true };
  }
  const launch = { pid: recorder.pid, ended: false };
  const end = () => {
    launch.ended = true;
  };
  recorder.once('error', end);
  recorder.once('exit', end);
  recorder.unref();
  return launch;
}

function captureStarted(deps, capture) {
  return (deps.fs.statSync(capture, { throwIfNoEntry: false })?.size ?? 0) > 0;
}

async function recorderStarted(deps, launch, capture) {
  for (let waited = 0; !launch.ended; waited += RECORDER_POLL_MS) {
    if (captureStarted(deps, capture)) {
      return true;
    }
    if (waited >= RECORDER_START_WAIT_MS) {
      return false;
    }
    await deps.sleep(RECORDER_POLL_MS);
  }
  return false;
}

async function beginRecording(deps) {
  const { env } = deps;
  requireSupportedRunner(deps);
  const base = serverBase(env['INPUT_ZEROPATH-URL']);
  requireVariables(env);
  const jobId = env['INPUT_JOB-ID'];
  const registration = await register(deps, base, {
    repository_id: env.GITHUB_REPOSITORY_ID,
    run: env.GITHUB_RUN_ID,
    attempt: env.GITHUB_RUN_ATTEMPT,
    job_id: jobId,
  });
  if (registration === null) {
    return;
  }
  const capture = path.join(env.RUNNER_TEMP, `zeropath-${registration.id}.pcap`);
  deps.out(maskCommand(registration.key));
  deps.out(annotation('notice', `Recording this job (registration ${registration.id}).`));
  saveState(deps, {
    id: registration.id,
    key: registration.key,
    started_at: deps.now().toISOString(),
    url: base,
    job_id: jobId,
  });
  const launch = launchRecorder(deps, capture);
  if (await recorderStarted(deps, launch, capture)) {
    saveState(deps, { capture, pid: String(launch.pid) });
    return;
  }
  if (!launch.ended && launch.pid !== undefined) {
    saveState(deps, { pid: String(launch.pid) });
  }
  deps.out(annotation('notice', RECORDER_DID_NOT_START));
}

function collectorStep(env) {
  const { GITHUB_ACTION_REPOSITORY: repository, GITHUB_ACTION_REF: ref } = env;
  return repository && ref ? `${repository}/collector@${ref}` : '<this action>/collector';
}

async function start(deps) {
  if (deps.env.INPUT_COMMAND) {
    deps.out(
      annotation(
        'error',
        `This action does not take a command input. To run a build command, use ${collectorStep(deps.env)} with the same command input.`,
      ),
    );
    return STEP_FAILED;
  }
  return neverFailTheJob(deps, 'Runtime monitoring did not start', () => beginRecording(deps));
}

function isRunning(deps, pid) {
  return deps.fs.existsSync(`/proc/${pid}`);
}

function childEnvironment(deps) {
  return Object.fromEntries(Object.entries(deps.env).filter(([name]) => name !== 'STATE_key'));
}

async function stopRecorder(deps, pid) {
  if (!isRunning(deps, pid)) {
    return;
  }
  try {
    await deps.execFile('sudo', ['-n', 'kill', '-INT', pid], { env: childEnvironment(deps) });
  } catch {
    return;
  }
  for (let waited = 0; waited < RECORDER_STOP_WAIT_MS && isRunning(deps, pid); waited += RECORDER_POLL_MS) {
    await deps.sleep(RECORDER_POLL_MS);
  }
}

function packageDirectory(deps) {
  const actionDirectory = deps.env.GITHUB_ACTION_PATH || __dirname;
  const collector = path.join(actionDirectory, 'collector');
  return deps.fs.existsSync(path.join(collector, '__main__.py')) ? collector : path.dirname(actionDirectory);
}

async function buildReport(deps, state, capture, output) {
  const environment = childEnvironment(deps);
  environment.ZEROPATH_JOB_ID = state.jobId;
  await deps.execFile(
    'python3',
    [
      '-I',
      packageDirectory(deps),
      'job-report',
      '--capture',
      capture,
      '--workspace',
      deps.env.GITHUB_WORKSPACE,
      '--started-at',
      state.startedAt,
      '--output',
      output,
    ],
    { env: environment, timeout: REPORT_TIMEOUT_MS },
  );
}

async function uploadOnce(deps, state, report) {
  const response = await deps.fetch(`${state.url}/api/cicd/runtime/jobs/${encodeURIComponent(state.id)}`, {
    method: 'PUT',
    headers: { authorization: `Bearer ${state.key}`, 'content-type': 'application/json' },
    body: report,
    signal: deps.timeout(UPLOAD_TIMEOUT_MS),
  });
  if (!response.ok) {
    throw new Error(`ZeroPath answered ${response.status}`);
  }
  const page = acceptedUrl((await response.json()).page);
  if (!page) {
    throw new Error('ZeroPath did not answer with a page to open');
  }
  return page;
}

async function upload(deps, state, report) {
  let failure;
  for (let attempt = 0; attempt < UPLOAD_ATTEMPTS; attempt += 1) {
    try {
      return await uploadOnce(deps, state, report);
    } catch (error) {
      failure = error;
    }
  }
  throw failure;
}

function markdownTarget(url) {
  return url.href.replace(/\(/g, '%28').replace(/\)/g, '%29');
}

function readState(env) {
  return {
    id: env.STATE_id,
    key: env.STATE_key,
    pid: env.STATE_pid,
    capture: env.STATE_capture,
    startedAt: env.STATE_started_at,
    url: env.STATE_url,
    jobId: env.STATE_job_id,
  };
}

async function reportJob(deps) {
  const { env } = deps;
  const state = readState(env);
  if (state.pid) {
    await stopRecorder(deps, state.pid);
  }
  if (!state.id) {
    return;
  }
  const capture = state.capture && deps.fs.existsSync(state.capture) ? state.capture : NO_CAPTURE;
  const output = path.join(env.RUNNER_TEMP, `zeropath-${state.id}.json`);
  await buildReport(deps, state, capture, output);
  const page = await upload(deps, state, deps.fs.readFileSync(output));
  deps.fs.appendFileSync(env.GITHUB_STEP_SUMMARY, `[Open in ZeroPath](${markdownTarget(page)})\n`);
}

function finish(deps) {
  return neverFailTheJob(deps, 'The job report was not uploaded', () => reportJob(deps));
}

function realDependencies() {
  return {
    env: process.env,
    fetch: (url, init) => fetch(url, init),
    spawn: childProcess.spawn,
    execFile: util.promisify(childProcess.execFile),
    fs,
    now: () => new Date(),
    out: (line) => process.stdout.write(`${line}\n`),
    sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
    timeout: (ms) => AbortSignal.timeout(ms),
  };
}

async function run(action) {
  const deps = realDependencies();
  process.on('uncaughtException', (error) => deps.out(annotation('warning', describe(error))));
  const exitCode = await action(deps);
  setImmediate(() => process.stdout.write('', () => process.exit(exitCode)));
}

module.exports = { start, finish, run };
