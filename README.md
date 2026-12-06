# ScreenZen

Block distracting websites on macOS — and make unblocking them deliberately tedious.

## How it works

- **System layer:** a root LaunchDaemon keeps blocked domains in `/etc/hosts` and puts them back within seconds if they are edited away.
- **Browser layer:** a per-user LaunchAgent watches open tabs in Safari, Chrome, Brave and Edge. It redirects any tab on a blocked site, including its subdomains, to a pause page. This layer still works when `/etc/hosts` is bypassed, for example by iCloud Private Relay.
- **Friction:** adding a site is instant. Removing or temporarily unblocking one costs a typing challenge: about 5 minutes of accurate typing.

## Install

Requires macOS with `/usr/bin/python3`. If it's missing, run `xcode-select --install`.

```bash
git clone https://github.com/shashithakurcsu/screenzen.git
cd screenzen
# Edit blocklist.txt first: removing a site later costs a typing challenge.
sudo ./install.sh
```

Then open Safari and Chrome. When macOS asks to let `python3` control each browser, click **Allow**. If you miss the prompt, go to System Settings › Privacy & Security › Automation.

## Usage

```bash
screenzen                      # show blocked sites
screenzen add site.com ...     # block more sites (no sudo, no challenge)
sudo screenzen unblock site.com --minutes 15   # temporary unblock (typing challenge)
sudo screenzen relock          # cancel temporary unblocks now
sudo screenzen remove site.com # permanently unblock (typing challenge)
sudo screenzen uninstall       # remove ScreenZen (typing challenge)
```

Logs are in `/var/log/screenzen.log` and `~/Library/Logs/screenzen-safari.log`.

## Moving your block list to another Mac

```bash
# On the old Mac
python3 -c "import json;print('\\n'.join(json.load(open('/usr/local/screenzen/config.json'))['blocked']))" > my-blocklist.txt
# On the new Mac, after install
screenzen add $(cat my-blocklist.txt)
```

## License

MIT
