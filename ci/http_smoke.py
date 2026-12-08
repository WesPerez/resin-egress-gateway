#!/usr/bin/env python3
"""Check startup and auth on the built digest with synthetic secrets and no upstream."""
import json, os, pathlib, subprocess, tempfile, time, urllib.error, urllib.request

def run(*args):
    return subprocess.check_output(args, text=True).strip()

def main():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise SystemExit("Hosted CI only")
    image = os.environ["IMAGE"]
    meta = json.loads(run("docker", "image", "inspect", image))[0]
    assert meta["Config"]["Labels"]["org.opencontainers.image.revision"] == os.environ["GITHUB_SHA"]
    container = None
    with tempfile.TemporaryDirectory() as directory:
        root = pathlib.Path(directory); root.chmod(0o755)
        (root / "token").write_text("synthetic-ci-token"); (root / "token").chmod(0o644)
        try:
            container = run("docker", "run", "-d", "--read-only", "--tmpfs", "/data:rw,uid=65532,gid=65532", "-p", "127.0.0.1::8080",
                "--mount", f"type=bind,src={root / 'token'},dst=/token,readonly",
                "-e", "GATEWAY_TOKEN_FILE=/token", "-e", "RESIN_PROXY_TOKEN_FILE=/token",
                "-e", "RESIN_BASE_URL=http://127.0.0.1:1", image)
            port = run("docker", "port", container, "8080/tcp").split(":")[-1]
            origin = "http://127.0.0.1:" + port
            client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            deadline = time.monotonic() + 30
            while True:
                try:
                    with client.open(origin + "/healthz", timeout=2) as response:
                        assert response.status == 200
                    break
                except (OSError, urllib.error.URLError):
                    if time.monotonic() >= deadline: raise
                    time.sleep(.25)
            try:
                client.open(origin + "/v1/forward", timeout=2)
            except urllib.error.HTTPError as error:
                assert error.code == 401, error.code
            else:
                raise AssertionError("Unauthenticated forwarding was accepted")
            print(json.dumps({"image":image,"revision":os.environ["GITHUB_SHA"],"health":200,"unauthenticated":401}))
        finally:
            if container:
                subprocess.run(["docker", "rm", "-f", container], check=True)

if __name__ == "__main__": main()
