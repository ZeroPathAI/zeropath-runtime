<p align="center">
  <a href="https://zeropath.com">
    <img src="https://sfo-zp-fe-assets.sfo3.cdn.digitaloceanspaces.com/ZeroPathPatch.svg" />
  </a>
</p>

# ZeroPath runtime monitoring

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Record the network destinations and file changes of a GitHub Actions job with one line.

## Use it

Add this as the first step of the job. Replace the placeholder with the full commit SHA of the release you chose.

```yaml
steps:
  - uses: ZeroPathAI/zeropath-runtime@<full commit SHA>
  - uses: actions/checkout@v4
  # your build steps
```

The recording is sent to ZeroPath and linked from the job summary. Turn on runtime monitoring for the repository in ZeroPath first: ZeroPath opens the pull request that adds this step to your jobs. See [Record a whole job](https://docs.zeropath.com/scanning/cicd-security#record-a-whole-job). In a repository without runtime monitoring turned on, the step prints a notice and records nothing.

To send it to a ZeroPath instance other than `https://zeropath.com`, set the `zeropath-url` input:

```yaml
  - uses: ZeroPathAI/zeropath-runtime@<full commit SHA>
    with:
      zeropath-url: https://zeropath.example.com
```

## What is recorded

- DNS lookups
- Outbound TCP connections, by destination
- TLS server names
- Changes to files tracked by Git

## Supported runners

GitHub-hosted Linux runners. Other runners record nothing and print a notice in the job log.

The recording action never fails the job, except for a step that passes the moved `command` input (see "Record one build command"). If recording cannot start, the job log shows a notice. If tcpdump is missing or does not start, the job log shows a notice and the run shows the network was not recorded, with file changes still recorded. If the report cannot be sent, the job log shows a warning. The job continues either way.

## Record one build command

`collector/` is a separate action that runs a single build command and saves a report for that command. Pass the command as a JSON array in the `command` input:

```yaml
  - uses: ZeroPathAI/zeropath-runtime/collector@<full commit SHA>
    with:
      command: '["make", "build"]'
```

The action at the root of this repository does not run commands: a step that passes `command` to it prints an error and fails, so change that step to `uses: <owner>/<repository>/collector@<full commit SHA>`.

## GitLab CI/CD

Mirror this repository into a GitLab project. Use `include:project` with that project's path, the full commit SHA as `ref`, and `/gitlab.yml` as the file. Extend `.zeropath-build-evidence` in the build job and set `ZP_BUILD_ARGV` to the JSON argument array. The identity starting the pipeline needs read access to that project.
