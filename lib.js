const childProcess = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const util = require('node:util');

const VERSION = '1.2.0';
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
const SENSOR_DIRECTORIES = { x64: 'linux-x64', arm64: 'linux-arm64' };
const SENSOR_PROGRAM = 'zeropath-sensor';
const READY_LINE = /^READY$/m;
const INSTALLED_RECORDER = '/opt/zeropath/recorder';
const INSTALL_INSTRUCTIONS = 'https://github.com/ZeroPathAI/zeropath-runtime#self-hosted-linux-runners';
const INSTALLED_RECORDING_ROOT = '/var/lib/zeropath';
const INSTALLED_CAPTURE_NAME = 'network.pcap';
const INSTALLED_PROCESSES_NAME = 'processes.json';
const INSTALLED_START_LIMIT_MS = 5000;
const INSTALLED_STOP_LIMIT_MS = 60000;
const INSTALLED_REMOVE_LIMIT_MS = 10000;
const INSTALLED_SCOPES = new Set(['job', 'job-and-containers']);
const FALLBACK_SCOPE = 'job';
const GITHUB_HOSTED = 'github-hosted';
const SELF_HOSTED = 'self-hosted';
const RUNNER_WORKER_PROGRAM = 'Runner.Worker';
const WORKER_LOG_NAME = /^Worker_.*\.log$/;
const ALERT_MODE = 'alert';
const STOP_MODE = 'stop';
const GUARD_ENTRY = /^(suffix|exact|address) \S+$/;
const NO_ATTACKERS = { suffix: [], exact: [], addresses: [] };
const ATTACKER_LISTS = [
  ['suffix', 'suffix'],
  ['exact', 'exact'],
  ['address', 'addresses'],
];
const GUARD_LIST_REJECTED = 'The list of known attackers was not accepted, so this job runs in Alert.';
const REFUSED_WHAT = new Map([
  ['runner_memory_read', 'a memory read'],
  ['known_attacker', 'a connection'],
]);
const MAX_REFUSAL_LINES = 5;
const PRINTABLE_TARGET = /^[A-Za-z0-9.:[\]-]+$/;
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

function supportedRunnerEnvironment(deps) {
  const { RUNNER_OS, RUNNER_ENVIRONMENT } = deps.env;
  if (RUNNER_OS !== 'Linux' || ![GITHUB_HOSTED, SELF_HOSTED].includes(RUNNER_ENVIRONMENT)) {
    throw new NotRecorded(
      'ZeroPath runtime monitoring records jobs on Linux runners only, so this job is not recorded.',
    );
  }
  if (deps.fs.existsSync('/.dockerenv')) {
    throw new NotRecorded(
      'ZeroPath runtime monitoring cannot record a job that runs in a container, so this job is not recorded.',
    );
  }
  if (RUNNER_ENVIRONMENT === SELF_HOSTED && !deps.fs.existsSync(INSTALLED_RECORDER)) {
    throw new NotRecorded(
      `This self-hosted runner does not have the ZeroPath recorder, so this job is not recorded. To install it, see ${INSTALL_INSTRUCTIONS}`,
    );
  }
  return RUNNER_ENVIRONMENT;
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
    return { id: body.id, key: body.key, mode: body.mode, attackers: body.attackers };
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

async function waitWithin(deps, budget, launch, isDone) {
  while (!launch.ended) {
    if (isDone()) {
      return true;
    }
    if (budget.remainingMs <= 0) {
      return false;
    }
    await deps.sleep(RECORDER_POLL_MS);
    budget.remainingMs -= RECORDER_POLL_MS;
  }
  return false;
}

function recorderStarted(deps, budget, launch, capture) {
  return waitWithin(deps, budget, launch, () => captureStarted(deps, capture));
}

function actionDirectory(deps) {
  return deps.env.GITHUB_ACTION_PATH || __dirname;
}

function sensorBinary(deps) {
  const directory = SENSOR_DIRECTORIES[deps.arch];
  if (directory === undefined) {
    return null;
  }
  const binary = path.join(actionDirectory(deps), 'sensor', directory, SENSOR_PROGRAM);
  return deps.fs.existsSync(binary) ? binary : null;
}

function processesFile(env, id) {
  return path.join(env.RUNNER_TEMP, `zeropath-${id}-processes.json`);
}

function guardFile(env, id) {
  return path.join(env.RUNNER_TEMP, `zeropath-${id}-guard`);
}

function understoodAttackers(attackers) {
  return (
    attackers !== null &&
    typeof attackers === 'object' &&
    ATTACKER_LISTS.every(
      ([, list]) => Array.isArray(attackers[list]) && attackers[list].every((name) => typeof name === 'string'),
    )
  );
}

function guardFileText({ mode = ALERT_MODE, attackers = NO_ATTACKERS }) {
  if ((mode !== ALERT_MODE && mode !== STOP_MODE) || !understoodAttackers(attackers)) {
    throw new Error(GUARD_LIST_REJECTED);
  }
  const entries = ATTACKER_LISTS.flatMap(([prefix, list]) => attackers[list].map((name) => `${prefix} ${name}`));
  if (!entries.every((entry) => GUARD_ENTRY.test(entry))) {
    throw new Error(GUARD_LIST_REJECTED);
  }
  return [mode, ...entries].map((line) => `${line}\n`).join('');
}

function writeGuardFile(deps, registration) {
  const file = guardFile(deps.env, registration.id);
  let text;
  try {
    text = guardFileText(registration);
  } catch (error) {
    deps.out(annotation('notice', error.message));
    text = guardFileText({ mode: ALERT_MODE, attackers: NO_ATTACKERS });
  }
  deps.fs.writeFileSync(file, text, { mode: 0o600 });
  return file;
}

function launchSensor(deps, binary, output, guard) {
  let sensor;
  try {
    sensor = deps.spawn('sudo', ['-n', binary, output, deps.env.GITHUB_WORKSPACE, guard], {
      detached: true,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
  } catch {
    return { pid: undefined, ended: true, ready: false, release() {} };
  }
  const launch = { pid: sensor.pid, ended: false, ready: false, release: () => sensor.stdout?.destroy() };
  const end = () => {
    launch.ended = true;
  };
  let announced = '';
  sensor.stdout?.on('data', (chunk) => {
    announced += chunk;
    launch.ready = READY_LINE.test(announced);
  });
  sensor.once('error', end);
  sensor.once('exit', end);
  sensor.unref();
  return launch;
}

async function signalProcess(deps, pid) {
  try {
    await deps.execFile('sudo', ['-n', 'kill', '-INT', pid], { env: childEnvironment(deps) });
    return true;
  } catch {
    return false;
  }
}

function beginSensor(deps, registration) {
  const binary = sensorBinary(deps);
  if (binary === null) {
    return null;
  }
  const output = processesFile(deps.env, registration.id);
  const guard = writeGuardFile(deps, registration);
  return { output, guard, launch: launchSensor(deps, binary, output, guard) };
}

async function settleSensor(deps, { output, guard, launch }, budget) {
  const ready = await waitWithin(deps, budget, launch, () => launch.ready);
  deps.fs.rmSync(guard, { force: true });
  launch.release();
  if (launch.ended || launch.pid === undefined) {
    return;
  }
  saveState(deps, { sensor_pid: String(launch.pid) });
  if (ready) {
    saveState(deps, { processes: output });
  } else {
    await signalProcess(deps, String(launch.pid));
  }
}

async function installedRecorderReady(deps, id) {
  try {
    const { stdout } = await deps.execFile(
      'sudo',
      ['-n', INSTALLED_RECORDER, 'start', id, deps.env.GITHUB_WORKSPACE],
      { env: childEnvironment(deps), timeout: INSTALLED_START_LIMIT_MS },
    );
    return READY_LINE.test(String(stdout));
  } catch {
    return false;
  }
}

async function beginInstalledRecorder(deps, id) {
  if (await installedRecorderReady(deps, id)) {
    saveState(deps, { recorder: 'installed' });
    return;
  }
  deps.out(annotation('notice', RECORDER_DID_NOT_START));
}

async function beginRecording(deps) {
  const { env } = deps;
  const runnerEnvironment = supportedRunnerEnvironment(deps);
  const base = serverBase(env['INPUT_ZEROPATH-URL']);
  requireVariables(env);
  const jobId = env['INPUT_JOB-ID'];
  const registration = await register(deps, base, {
    repository_id: env.GITHUB_REPOSITORY_ID,
    run: env.GITHUB_RUN_ID,
    attempt: env.GITHUB_RUN_ATTEMPT,
    job_id: jobId,
    version: VERSION,
  });
  if (registration === null) {
    return;
  }
  deps.out(maskCommand(registration.key));
  deps.out(annotation('notice', `Recording this job (registration ${registration.id}).`));
  saveState(deps, {
    id: registration.id,
    key: registration.key,
    started_at: deps.now().toISOString(),
    url: base,
    job_id: jobId,
  });
  if (runnerEnvironment === SELF_HOSTED) {
    await beginInstalledRecorder(deps, registration.id);
    return;
  }
  const capture = path.join(env.RUNNER_TEMP, `zeropath-${registration.id}.pcap`);
  const budget = { remainingMs: RECORDER_START_WAIT_MS };
  const launch = launchRecorder(deps, capture);
  const sensor = beginSensor(deps, registration);
  if (await recorderStarted(deps, budget, launch, capture)) {
    saveState(deps, { capture, pid: String(launch.pid) });
  } else {
    if (!launch.ended && launch.pid !== undefined) {
      saveState(deps, { pid: String(launch.pid) });
    }
    deps.out(annotation('notice', RECORDER_DID_NOT_START));
  }
  if (sensor !== null) {
    await settleSensor(deps, sensor, budget);
  }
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

async function stopRecorders(deps, pids) {
  const running = pids.filter((pid) => isRunning(deps, pid));
  const stopped = await Promise.all(running.map((pid) => signalProcess(deps, pid)));
  const signalled = running.filter((pid, index) => stopped[index]);
  for (
    let waited = 0;
    waited < RECORDER_STOP_WAIT_MS && signalled.some((pid) => isRunning(deps, pid));
    waited += RECORDER_POLL_MS
  ) {
    await deps.sleep(RECORDER_POLL_MS);
  }
}

function packageDirectory(deps) {
  const directory = actionDirectory(deps);
  const collector = path.join(directory, 'collector');
  return deps.fs.existsSync(path.join(collector, '__main__.py')) ? collector : path.dirname(directory);
}

async function runCollector(deps, state, inputs, output) {
  const environment = childEnvironment(deps);
  environment.ZEROPATH_JOB_ID = state.jobId;
  await deps.execFile(
    'python3',
    [
      '-I',
      packageDirectory(deps),
      'job-report',
      '--capture',
      inputs.capture,
      '--workspace',
      deps.env.GITHUB_WORKSPACE,
      '--started-at',
      state.startedAt,
      '--processes',
      inputs.processes,
      '--worker-log',
      inputs.workerLog,
      ...(inputs.scope ? ['--scope', inputs.scope] : []),
      '--recorder-version',
      VERSION,
      ...(inputs.stoppedEarly ? ['--stopped-early'] : []),
      '--output',
      output,
    ],
    { env: environment, timeout: REPORT_TIMEOUT_MS },
  );
}

async function buildReport(deps, state, inputs, output) {
  try {
    await runCollector(deps, state, inputs, output);
  } catch (error) {
    if (inputs.processes === NO_CAPTURE) {
      throw error;
    }
    await runCollector(deps, state, { ...inputs, processes: NO_CAPTURE }, output);
  }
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
    sensorPid: env.STATE_sensor_pid,
    installedRecorder: env.STATE_recorder === 'installed',
    processes: env.STATE_processes,
    capture: env.STATE_capture,
    startedAt: env.STATE_started_at,
    url: env.STATE_url,
    jobId: env.STATE_job_id,
  };
}

function parentPid(deps, pid) {
  const stat = deps.fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
  return Number(
    stat
      .slice(stat.lastIndexOf(')') + 1)
      .trim()
      .split(/\s+/)[1],
  );
}

function newestWorkerLog(deps, diagnostics) {
  const logs = deps.fs
    .readdirSync(diagnostics)
    .filter((name) => WORKER_LOG_NAME.test(name))
    .map((name) => ({ name, modified: deps.fs.statSync(path.join(diagnostics, name)).mtimeMs }))
    .sort((a, b) => b.modified - a.modified || (a.name < b.name ? 1 : -1));
  return logs.length > 0 ? path.join(diagnostics, logs[0].name) : NO_CAPTURE;
}

function workerLog(deps) {
  try {
    for (let pid = deps.pid; pid > 1; pid = parentPid(deps, pid)) {
      const executable = deps.fs.readlinkSync(`/proc/${pid}/exe`);
      if (path.basename(executable) === RUNNER_WORKER_PROGRAM) {
        return newestWorkerLog(deps, path.join(path.dirname(path.dirname(executable)), '_diag'));
      }
    }
  } catch {
    return NO_CAPTURE;
  }
  return NO_CAPTURE;
}

function existingOrNone(deps, file) {
  return file && deps.fs.existsSync(file) ? file : NO_CAPTURE;
}

function refusalTarget(target) {
  return typeof target === 'string' && PRINTABLE_TARGET.test(target) && !target.includes('::') ? target : null;
}

function refusalLine(incident) {
  const target = refusalTarget(incident.target);
  return `ZeroPath refused ${REFUSED_WHAT.get(incident.kind)}${target === null ? '' : `: ${target}`}. See the run page.`;
}

function announceRefusals(deps, output) {
  try {
    const { incidents } = JSON.parse(deps.fs.readFileSync(output));
    const refused = incidents.filter((incident) => incident.refused === true && REFUSED_WHAT.has(incident.kind));
    refused.slice(0, MAX_REFUSAL_LINES).forEach((incident) => deps.out(refusalLine(incident)));
    if (refused.length > MAX_REFUSAL_LINES) {
      deps.out(`ZeroPath refused ${refused.length - MAX_REFUSAL_LINES} more. See the run page.`);
    }
  } catch (error) {
    deps.out(annotation('warning', `The refusals were not listed: ${describe(error)}`));
  }
}

async function uploadReport(deps, state, output) {
  announceRefusals(deps, output);
  const page = await upload(deps, state, deps.fs.readFileSync(output));
  deps.fs.appendFileSync(deps.env.GITHUB_STEP_SUMMARY, `[Open in ZeroPath](${markdownTarget(page)})\n`);
}

async function stopInstalledRecorder(deps, id) {
  const notCaptured = { capture: NO_CAPTURE, processes: NO_CAPTURE, scope: FALLBACK_SCOPE };
  try {
    const { stdout } = await deps.execFile('sudo', ['-n', INSTALLED_RECORDER, 'stop', id], {
      env: childEnvironment(deps),
      timeout: INSTALLED_STOP_LIMIT_MS,
    });
    const scope = String(stdout).trim();
    if (!INSTALLED_SCOPES.has(scope)) {
      return notCaptured;
    }
    const directory = path.join(INSTALLED_RECORDING_ROOT, id);
    return {
      capture: existingOrNone(deps, path.join(directory, INSTALLED_CAPTURE_NAME)),
      processes: existingOrNone(deps, path.join(directory, INSTALLED_PROCESSES_NAME)),
      scope,
    };
  } catch {
    return notCaptured;
  }
}

async function removeInstalledRecording(deps, id) {
  try {
    await deps.execFile('sudo', ['-n', INSTALLED_RECORDER, 'remove', id], {
      env: childEnvironment(deps),
      timeout: INSTALLED_REMOVE_LIMIT_MS,
    });
  } catch (error) {
    deps.out(annotation('warning', `The recording was not removed: ${describe(error)}`));
  }
}

async function reportInstalledRecorderJob(deps, state) {
  try {
    const recording = await stopInstalledRecorder(deps, state.id);
    const output = path.join(deps.env.RUNNER_TEMP, `zeropath-${state.id}.json`);
    await buildReport(deps, state, { ...recording, workerLog: workerLog(deps) }, output);
    await uploadReport(deps, state, output);
  } finally {
    await removeInstalledRecording(deps, state.id);
  }
}

async function reportJob(deps) {
  const { env } = deps;
  const state = readState(env);
  if (state.installedRecorder) {
    await reportInstalledRecorderJob(deps, state);
    return;
  }
  const started = [state.capture && state.pid, state.processes && state.sensorPid].filter(Boolean);
  const stoppedEarly = started.some((pid) => !isRunning(deps, pid));
  const stopping = [state.pid, state.sensorPid].filter(Boolean);
  if (stopping.length > 0) {
    await stopRecorders(deps, stopping);
  }
  if (!state.id) {
    return;
  }
  const output = path.join(env.RUNNER_TEMP, `zeropath-${state.id}.json`);
  const sensorOutput = processesFile(env, state.id);
  try {
    await buildReport(
      deps,
      state,
      {
        capture: existingOrNone(deps, state.capture),
        processes: existingOrNone(deps, state.processes),
        workerLog: workerLog(deps),
        stoppedEarly,
      },
      output,
    );
  } finally {
    deps.fs.rmSync(sensorOutput, { force: true });
  }
  await uploadReport(deps, state, output);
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
    arch: process.arch,
    pid: process.pid,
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
