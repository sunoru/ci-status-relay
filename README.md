# CI Status Relay (from GitHub to Forgejo)

This is a small server that helps report the results of GitHub Actions to the commit status on Forgejo.

## Why

Codeberg and self-hosted Forgejo instances usually have very limited resources for CI, especially in that
they don't have Windows and macOS based runners. Meanwhile, GitHub offers free runners for public
repositories, so it's handy to keep a mirror there just for the heavy CI work.

Since the projects are still mainly hosted on Forgejo, we want to show the statuses of GitHub CI on Forgejo.
This project is a relay server that sends those statuses to Forgejo.

## Usage

The example below uses a existing deployed server on https://ci-status-relay.sunoru.com. You can
replace the URL with your own chosen host.

You need a repository on Forgejo and a mirror of it on GitHub that runs GitHub Actions. It's recommended to
[set up a push mirror][push-mirror] to make it automated.

1. **Create a Forgejo access token** with the `write:repository` permission to your repository.

2. **Find the ID of your GitHub repository.** It's the top-level `id` field in
   `https://api.github.com/repos/OWNER/REPO`. You can also fetch it with

```bash
GITHUB_REPO=owner/repo # replace by your own repo name.
curl https://api.github.com/repos/$GITHUB_REPO | jq .id
```

3. **Seal your token** with the form https://ci-status-relay.sunoru.com/seal or directly send a POST request
   to the `seal` API:

```bash
GITHUB_REPO_ID= # fill in the ID you found above
FORGEJO_URL=https://codeberg/org  # or the URL to your Forgejo instance
FORGEJO_REPO=$GITHUB_REPO  # change it if you have different repo names on Forgejo
read -rs FORGEJO_TOKEN  # read in the token generated in Step 1.
curl https://ci-status-relay.sunoru.com/seal \
    -X POST -H "Content-Type: application/json" \
    -d @- <<EOF
{
    "github_repository_id": "$GITHUB_REPO_ID",
    "forgejo_url": "$FORGEJO_URL",
    "forgejo_repository": "$FORGEJO_REPO",
    "forgejo_token": "$FORGEJO_TOKEN",
}
EOF
```

> [!NOTE] The sealed data can only be decrypted by the server that seals it. The result will be a json object
> that contains a `payload_url` and a `secret`. They are only generated once and are unique.

4. **Add a webhook** in your GitHub repository. Go to repo Settings -> Webhooks -> Add webhook:

   | Field        | Value                                                       |
   | ------------ | ----------------------------------------------------------- |
   | Payload URL  | the `payload_url`                                           |
   | Content type | `application/json`                                          |
   | Secret       | the `secret`                                                |
   | Events       | "Let me select individual events" -> only **Workflow jobs** |

> [!NOTE]
> To avoid the same workflows are run on both platforms, it's recommended to disable Actions on the Forgejo
> side, or separate the workflows in `.forgejo/workflows` and `.github/workflows` so Forgejo will only run
> the ones defined under the former folder.

After the setup, push a commit to both (Forgejo first), and the workflow jobs will show up on Forgejo as
`github/<workflow>/<job>`.

### Relay only some workflows

By default, the statuses of all workflows are relayed. If you want to specify only a few of them, you can add
`workflow=<workflow_name>` queries to the payload URL like:

```
&workflow=Test&workflow=Build%20Docs
```

### Statuses

| GitHub                                             | Forgejo             |
| -------------------------------------------------- | ------------------- |
| `queued`, `waiting`                                | `pending` (waiting) |
| `in_progress` when the first step is `in_progress` | `pending` (started) |
| `success`                                          | `success`           |
| `failure`, `timed_out`                             | `failure`           |
| `cancelled`                                        | `error`             |
| `skipped`, `neutral`                               | `skipped`           |

## Deploy for self-hosting

There are mainly two ways to deploy this relay server, using the [released docker image](https://codeberg.org/sunoru/-/packages/container/ci-status-relay), or build from the source.

### Deploy with docker

To run a relay server, you first need to generate a secret key that will be used to encrypt and decrypt data:

```bash
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/data" \
    codeberg.org/sunoru/ci-status-relay:v0.3 --keys /data/keys.txt keygen
```

And the server can be started with:

```bash
docker run --rm --user "$(id -u):$(id -g)" -p 127.0.0.1:9774:9774 \
    -v "$PWD/keys.txt:/run/secrets/keys.txt:ro" \
    codeberg.org/sunoru/ci-status-relay:v0.3
```

### Build from source

Just clone the repo or download the source code from the release page, and build it with:

```
cargo build --release --locked
```

The executable will be at `./target/release/ci-status-relay`.

Use `ci-status-relay keygen` to generate a key file and `ci-status-relay serve` to start the server.

Put the server behind an HTTPS reverse proxy that keeps the `Host` header and remember to back up and keep
`keys.txt` safe. Without it, all existing payload URLs won't work.

## Security

The server stores nothing. Your token is encrypted and encoded in the payload URL, and it can be decrypted by
the server. This means whoever has access to the server can read it, so host your own if you don't trust it.

The webhook payload is signed with the secret that is only available to GitHub and our server, so any
requests without valid signatures are rejected.

To revoke the access, you can delete the token on Forgejo.

## License

This project is open sourced under [AGPLv3](./LICENSE).

[push-mirror]: https://forgejo.org/docs/latest/user/repo-mirror/#setting-up-a-push-mirror-from-forgejo-to-github
