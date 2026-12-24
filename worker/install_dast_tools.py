import json
import os
import platform
import shutil
import stat
import urllib.request
import zipfile

ARCH_MAP = {
    "x86_64": "amd64",
    "amd64": "amd64",
    "aarch64": "arm64",
    "arm64": "arm64",
}
arch = ARCH_MAP.get(platform.machine().lower())
if not arch:
    raise SystemExit(f"Unsupported architecture: {platform.machine()}")

os.makedirs("/go/bin", exist_ok=True)
HEADERS = {"User-Agent": "ironguard-docker-build"}


def install_release(repo: str, tool: str, tag_path: str) -> None:
    api_url = f"https://api.github.com/repos/{repo}/releases/{tag_path}"
    req = urllib.request.Request(api_url, headers=HEADERS)
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    suffix = f"_linux_{arch}.zip"
    assets = data.get("assets", [])
    match = next(
        (
            a
            for a in assets
            if a.get("name", "").lower().startswith(f"{tool}_")
            and a.get("name", "").lower().endswith(suffix)
        ),
        None,
    )
    if not match:
        names = [a.get("name", "") for a in assets]
        raise SystemExit(f"No {tool} asset ending with {suffix} in {api_url}. Found: {names}")

    asset_name = match["name"]
    asset_url = match["browser_download_url"]
    zip_path = f"/tmp/{asset_name}"
    print(f"Downloading {asset_name} ...", flush=True)

    req2 = urllib.request.Request(asset_url, headers=HEADERS)
    with urllib.request.urlopen(req2, timeout=180) as r, open(zip_path, "wb") as out:
        shutil.copyfileobj(r, out)

    dest = f"/go/bin/{tool}"
    with zipfile.ZipFile(zip_path) as zf:
        member = next(
            (m for m in zf.namelist() if not m.endswith("/") and os.path.basename(m) == tool),
            None,
        )
        if not member:
            raise SystemExit(f"Binary {tool} not found inside {asset_name}")
        with zf.open(member) as src, open(dest, "wb") as dst:
            shutil.copyfileobj(src, dst)

    os.chmod(dest, os.stat(dest).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    os.remove(zip_path)
    print(f"Installed {dest}", flush=True)


install_release("projectdiscovery/nuclei", "nuclei", "tags/v3.11.1")
install_release("projectdiscovery/katana", "katana", "latest")