<p align="center">
  <a href="https://zeropath.com">
    <img src="https://sfo-zp-fe-assets.sfo3.cdn.digitaloceanspaces.com/ZeroPathPatch.svg" />
  </a>
</p>

# ZeroPath runtime monitoring

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Record the network destinations and file changes of a GitHub Actions job with one line.

## Use it

Turn on runtime monitoring for the repository in ZeroPath. ZeroPath opens a pull request that adds this line as the first step of each job, pinned to the full commit SHA of a release:

```yaml
steps:
  - uses: ZeroPathAI/zeropath-runtime@<full commit SHA>
  - uses: actions/checkout@v4
  # your build steps
```

The job summary links to the repository's runtime page in ZeroPath. See [Record a whole job](https://docs.zeropath.com/scanning/cicd-security#record-a-whole-job).

For a ZeroPath environment other than `https://zeropath.com`, the pull request also sets the `zeropath-url` input.

## What is recorded

- DNS lookups
- Outbound TCP connections, by destination
- TLS server names
- Changes to files tracked by Git

## Supported runners

GitHub-hosted Linux runners. Recording problems never fail a job. On other runners, or when recording cannot start, the step says why in the job log and the job continues. In a repository without runtime monitoring turned on, the step records nothing.

## Record one build command

The `collector` action runs one build command and saves a report for it. Pass the command as a JSON array:

```yaml
  - uses: ZeroPathAI/zeropath-runtime/collector@<full commit SHA>
    with:
      command: '["make", "build"]'
```

## GitLab CI/CD

Mirror this repository into a GitLab project. Use `include:project` with that project's path, the full commit SHA as `ref`, and `/gitlab.yml` as the file. Extend `.zeropath-build-evidence` in the build job and set `ZP_BUILD_ARGV` to the JSON argument array. The identity starting the pipeline needs read access to that project. See [Extend a GitLab job](https://docs.zeropath.com/scanning/cicd-security#extend-a-gitlab-job).
