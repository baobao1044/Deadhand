import json, subprocess, sys, threading, time, os

cmd = [r"C:\Users\Admin\AppData\Local\agy\bin\agy.exe", "--remote-agent", "acp", "--dangerously-skip-permissions"]
p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", bufsize=1)
next_id = 0

def send(method, params):
    global next_id
    next_id += 1
    msg = {"jsonrpc":"2.0","id":next_id,"method":method,"params":params}
    p.stdin.write(json.dumps(msg)+"\n"); p.stdin.flush()
    return next_id

def reader():
    for line in p.stdout:
        line=line.strip()
        if not line: continue
        print("<<", line[:1200], flush=True)

threading.Thread(target=reader, daemon=True).start()
err_thread = threading.Thread(target=lambda: [print("ERR", l.rstrip()[:500], flush=True) for l in p.stderr], daemon=True)
err_thread.start()

send("initialize", {"protocolVersion": 1, "clientCapabilities": {"fs": {"readTextFile": True, "writeTextFile": True}, "terminal": True}})
time.sleep(2)
send("session/new", {"cwd": r"C:\Users\Admin\Downloads\Deadhand", "mcpServers": []})
time.sleep(4)
# Try prompt after session/new; id may be returned in notification we cannot easily capture here.
send("session/prompt", {"sessionId": "1", "prompt": [{"type":"text","text":"Run exactly: pwd; hostname; uname -a; command -v docker || true; nproc. Then reply with the raw output only. Do not read or write files."}]})
time.sleep(40)
p.terminate()
try: p.wait(timeout=5)
except Exception: p.kill()
