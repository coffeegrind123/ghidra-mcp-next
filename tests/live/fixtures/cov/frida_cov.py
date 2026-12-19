# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Record a Frida-flavor drcov log with Lighthouse's own tracer, for fixtures.yml.

usage: frida_cov.py <frida-drcov.py> <out.log> <argv...>

Lighthouse's frida-drcov.py only attaches to a running process, and the fixture
exits in milliseconds. So this spawns the program suspended, loads Lighthouse's
Stalker script unchanged (module map, block encoding) and writes the log with
its own header and block writer. Two changes in when it runs, not in what:

- Its thread loop runs from a hook on main(), not at load: in a process spawned
  suspended, Process.enumerateThreads() is empty (measured with Frida 16.1.11), so
  nothing would be followed. A hook on __libc_start_main never fired (it had
  already run where spawn stops), and one on printf starts after the fixture's
  path_a. main is found through the symbol table, which the fixture keeps.
- A hook on exit() flushes Stalker and holds the process until the last blocks
  have reached Python, since Stalker drains its queue on a timer and a short run
  would end first.
"""

import importlib.util
import json
import sys
import threading

import frida

# Lighthouse's script: setup, then the thread loop that starts following.
THREAD_LOOP = "Process.enumerateThreads({"
START_HOOK = """
Interceptor.attach(DebugSymbol.getFunctionByName('main'), {
    onEnter: function () { stalk_threads(); }
});
"""
EXIT_HOOK = """
Interceptor.attach(Module.getExportByName(null, 'exit'), {
    onEnter: function () {
        Stalker.flush();
        send({flushed: 1});
        recv('go', function () {}).wait();
    }
});
"""
# Time for queued block messages to arrive after the flush, before exit goes on.
DRAIN_S = 1.0


def main(tracer: str, out: str, argv: list[str]) -> None:
    spec = importlib.util.spec_from_file_location("frida_drcov", tracer)
    lh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lh)
    lh.outfile = out

    device = frida.get_local_device()
    pid = device.spawn(argv)
    session = device.attach(pid)
    gone = threading.Event()
    session.on("detached", lambda *_: gone.set())
    js = lh.js % (json.dumps(["all"]), json.dumps(["all"]))
    if js.count(THREAD_LOOP) != 1:
        sys.exit(f"{tracer}: expected one {THREAD_LOOP!r}; the script changed")
    setup, loop = js.split(THREAD_LOOP)
    js = f"{setup}function stalk_threads() {{\n{THREAD_LOOP}{loop}\n}}\n{START_HOOK}{EXIT_HOOK}"
    script = session.create_script(js)

    def on_message(msg, data):
        if msg.get("type") != "send":
            print("[script]", msg, file=sys.stderr)
            return
        if msg["payload"].get("flushed"):
            # Not a sleep here: this callback's thread delivers the late blocks.
            threading.Timer(DRAIN_S, script.post, ({"type": "go"},)).start()
            return
        lh.on_message(msg, data)

    script.on("message", on_message)
    script.load()
    device.resume(pid)
    if not gone.wait(60):
        sys.exit("target did not exit")
    lh.save_coverage()
    print(f"{out}: {len(lh.modules)} modules, {len(lh.bbs)} blocks")
    if not lh.modules or not lh.bbs:
        sys.exit("no modules or no blocks recorded")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3:])
