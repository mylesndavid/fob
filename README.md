<div align="center">

<img src="docs/icon.png" width="112" alt="">

# Fob

**A USB drive that holds all your keys.**<br>
Plug it in, type your password once, and your AI agents can use your keys without seeing them.<br>
Pull it out and everything stops.

[![test](https://github.com/mylesndavid/fob/actions/workflows/test.yml/badge.svg)](https://github.com/mylesndavid/fob/actions/workflows/test.yml)
[![MIT license](https://img.shields.io/badge/license-MIT-2e8c80)](LICENSE)
![macOS and Linux](https://img.shields.io/badge/runs%20on-macOS%20%7C%20Linux-2e8c80)

<img src="docs/unlock.png" width="310" alt="Fob's password window: Welcome back, Sam. You just plugged in your Fob.">

</div>

## Why

Agents need credentials, so keys end up in `.env` files, chat logs and notes. An attacker who reaches one of those gets everything. If your owner logins and recovery codes were there too, you can't even take your accounts back.

Fob fixes both halves:

- **Agents use keys without holding them.** An agent asks Fob to make a request. Fob adds the key, sends it, and hides the key if it comes back in the reply.
- **You keep a way back in.** Owner logins and recovery codes live in a separate break-glass drawer with its own password. `fob checkup` tells you which accounts you couldn't recover today. `fob incident` tells you what to do, in order, when it happens.

No account, no server, no cloud. One small program and a folder of standard [age](https://age-encryption.org) files.

## Get started

```sh
curl -fsSL https://raw.githubusercontent.com/mylesndavid/fob/main/install.sh | sh
```

Then pick your USB drive. If it isn't plugged in yet, plug it in and it shows up:

```
  ◆ Fob  setup

  Which USB drive should hold your keys?

  › STICK                   62 GB    empty
    PHOTOS                  128 GB   14 items on it, which stay

  Nothing on the drive is erased.

  ↑↓ move   Enter choose   Esc quit
```

You choose two passwords, one for each drawer, and that's it. Run the same line again any time to update your Fob; your keys aren't touched. macOS may ask you to allow access to the drive.

Then copy any API key and run:

```sh
fob save
```

Fob recognises keys from GitHub, OpenAI, Anthropic, Stripe and others, saves it with the right rules, and clears your clipboard.

Now tell your agent **"use my fob"**. The drive carries a `SKILL.md` that teaches it how. `fob skill install` adds that skill for Claude Code and Codex.

## Files too

`.env` files, SSH keys, certificates, service account JSON, kubeconfigs: anything up to 1 MB.

```sh
fob save .env          # saved as "shop.env", after the folder it's in
fob save deploy.pem
```

Or type `fob` and drag the file into the window. Then:

```sh
fob run --with shop.env -- npm run dev                        # gets every variable in the file
fob run --with deploy.pem -- ssh -i {deploy.pem} me@server    # {name} becomes the file's path
```

Google, AWS and Kubernetes credential files are found automatically, so `fob run --with kubeconfig -- kubectl get pods` just works. To get a file back, select it in `fob` and press `s`.

Saving doesn't delete the original. Once you have a second Fob, delete it yourself.

## Your password manager

Type `fob`:

<img src="docs/manager.svg" width="760" alt="The Fob password manager in a terminal, listing six saved keys and logins">

Arrow keys move and Enter copies; the clipboard clears after 30 seconds. Paste anywhere to add something new. It asks for your password each time you open it, so an agent can't use this screen to read your keys.

## What an agent does

```console
$ fob http github GET /user
{"login":"you", ...}

$ fob http github GET https://evil.example/
fob: refused: "github" may only be sent to api.github.com, not evil.example

$ fob run --with github --why "Open the pull request" -- gh pr create --fill
```

Nothing asks you to approve each step. Instead, a small card tells you when a key gets used, and when Fob blocks something:

<p>
<img src="docs/used.png" width="310" alt="Notification: Fob used github. Reading from api.github.com">
<img src="docs/blocked.png" width="310" alt="Notification: Fob blocked github. Something tried to send it to evil.example">
</p>

Fob won't send a key for a service it knows to any other website (`fob services` lists them). A key it doesn't recognise works anywhere, unless you add `--host api.example.com`.

**Want more control?** `fob confirm on` shows you every write, delete and program before it happens. Only you can turn it off again. To guard a single key, add it with `--ask always`.

## Two drawers

| | Everyday | Break-glass |
|---|---|---|
| **Holds** | API keys and logins | Owner logins, root keys, recovery codes |
| **Opens** | Once per plug-in | With its own password, every single time |
| **Agents** | Can use API keys while it's plugged in | Only when you type that password, one request at a time |
| **Keep the password** | In your head | On paper, away from the drive |

Access ends when you pull the drive, run `fob lock`, or let the computer sleep.

## Everyday commands

| | |
|---|---|
| `fob` | Open the password manager |
| `fob save` | Save the key you just copied |
| `fob save .env` | Save a whole file |
| `fob add google --breakglass` | Store a way back into an account |
| `fob list` | See what's saved, without the values |
| `fob log` | See every time a key was used |
| `fob checkup` | Find accounts you couldn't recover today |
| `fob incident` | Get a recovery plan after a hack |
| `fob setup` | Set up a new drive, or update one |
| `fob clone /Volumes/BACKUP` | Make a second Fob |
| `fob lock` | Lock without unplugging |

`fob help` has the rest.

## Read this before you trust it

- **Fob is new and has not been independently audited.**
- It protects against leaked files, lost drives, and careless or tricked agents. **It cannot protect an unlocked drive on a computer an attacker already controls.** [SECURITY.md](SECURITY.md) says exactly what is and isn't covered.
- `fob run` hands the key or file to that program. `fob http` never does. Prefer `http`.
- A drive can fail or get lost, and nobody can reset your passwords. **Make a second Fob.**
- It's been used most on macOS. On Linux the automated tests pass, but the password windows (which need `zenity`) haven't been tried by hand yet. There's no Windows version.

## If Fob disappears

Your keys don't. The standard `age` tool opens them:

```sh
age -d keys/daily.age > key.txt
age -d -i key.txt secrets/ID.age    # file names are random; the name is inside
```

The result is a small piece of JSON with the key in `value`. For files that aren't text, `value` is base64.

Delete `key.txt` afterwards.

## Build it yourself

You need [Go](https://go.dev/dl/) 1.26 or newer. On a Mac, also run `xcode-select --install` once.

```sh
git clone https://github.com/mylesndavid/fob && cd fob
./scripts/build.sh
./dist/fob-darwin-arm64 setup   # pick the program for your computer
```

## Contributing

Bug reports and new services are welcome. A service is one entry in [`internal/catalog/catalog.go`](internal/catalog/catalog.go).

```sh
go test ./...
GOCACHE=$(go env GOCACHE) ./scripts/e2e.sh   # macOS: mounts a real disk image, then yanks it
```

A plain `go build` from a fresh clone uses ordinary macOS dialogs; `./scripts/build.sh` adds Fob's own windows.

Found a security problem? Please [report it privately](https://github.com/mylesndavid/fob/security/advisories/new).

## License

[MIT](LICENSE). Credits are in [NOTICE](NOTICE).
