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
- The workflow step and the programs behind each connection and file change

## Privacy

Full command lines never leave the runner. For each program, the report carries its name, the script it runs and a subcommand such as `install`. Other arguments, text passed to a shell with `-c` and environment variables are left out.

## Supported runners

GitHub-hosted Linux runners, and self-hosted Linux runners that have the recorder installed. See [Self-hosted Linux runners](#self-hosted-linux-runners). Recording problems never fail a job. On other runners, or when recording cannot start, the step says why in the job log and the job continues. In a repository without runtime monitoring turned on, the step records nothing.

## Self-hosted Linux runners

Install the recorder once on each machine, or bake it into the runner image. Run this as an administrator, with the full commit SHA of the release you use:

```sh
git clone --quiet https://github.com/ZeroPathAI/zeropath-runtime &&
git -C zeropath-runtime checkout --quiet <full commit SHA> &&
sudo zeropath-runtime/self-hosted/install.sh
```

When one runner service runs on the machine, the installer finds its account. Otherwise pass the account that runs your jobs: `sudo zeropath-runtime/self-hosted/install.sh --user NAME`. Run the installer again with a newer release to update the machine.

### Requirements and limits

- Linux x64 or arm64, kernel 5.11 or newer with BTF, `tcpdump`, `python3` 3.9 or newer, `git` and `sudo`
- Persistent machines, or VM images with the installer baked in
- Not Kubernetes or pod-based runners
- Not jobs that run in a container
- Not macOS or Windows

### What the installer changes

- `/opt/zeropath/recorder`, `/opt/zeropath/zeropath-sensor` and `/opt/zeropath/collector.pyz`, owned by root
- `/var/lib/zeropath`, where recordings live while a job runs
- `/etc/sudoers.d/zeropath`, which lets the runner account start `/opt/zeropath/recorder` as root and nothing else

Remove these with `sudo zeropath-runtime/self-hosted/install.sh --remove`. Other files in `/opt/zeropath` stay.

### Several runners on one machine

Each report holds only the connections of its own job. Containers are included when the machine runs one runner, and only if they started after the job did. With several runners, a connection has a name only when the job's own TLS handshake carried that name. Otherwise it is shown by address.

Only root can read the recording of the whole machine. When the job ends, root keeps that job's part, deletes the rest and gives the part to the account that ran the job. Jobs of one account can still reach each other's files and processes, so give each account its own machine when jobs must be fully separate.

### Offline install

The installer reads only files next to itself and uses no network. On a machine without access to github.com, copy the repository at the pinned commit to the machine, for example from an internal mirror or with `git archive`. Confirm the commit with `git rev-parse HEAD`, then run `sudo self-hosted/install.sh` from the copy.

## Record one build command

The `collector` action runs one build command and saves a report for it. Pass the command as a JSON array:

```yaml
  - uses: ZeroPathAI/zeropath-runtime/collector@<full commit SHA>
    with:
      command: '["make", "build"]'
```

## GitLab CI/CD

Mirror this repository into a GitLab project. Use `include:project` with that project's path, the full commit SHA as `ref`, and `/gitlab.yml` as the file. Extend `.zeropath-build-evidence` in the build job and set `ZP_BUILD_ARGV` to the JSON argument array. The identity starting the pipeline needs read access to that project. See [Extend a GitLab job](https://docs.zeropath.com/scanning/cicd-security#extend-a-gitlab-job).
