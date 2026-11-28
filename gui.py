"""FileGuard — Desktop GUI (customer-facing).

A simple window so customers never touch a terminal:
  • Setup tab : enter license key + Telegram API + log in (code dialog).
  • Control    : Start / Stop the protection, live status and log.

Run from source:   python gui.py
Packaged as .exe:  double-click FileGuard.exe  (see build_exe.py)

The guard itself runs as a child process (`--run-guard`), so Start/Stop is
clean and a crash in the guard never takes down the window.
"""

from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading

APP_DIR = os.path.dirname(os.path.abspath(__file__))


# --------------------------------------------------------------------------
# Guard child-process entry: `python gui.py --run-guard` (or FileGuard.exe …)
# --------------------------------------------------------------------------
def _run_guard() -> None:
    os.chdir(APP_DIR)
    import userbot
    userbot.main()


# --------------------------------------------------------------------------
# GUI
# --------------------------------------------------------------------------
def _launch_gui() -> None:
    import tkinter as tk
    from tkinter import ttk, messagebox, simpledialog

    import config
    import licensing

    os.chdir(APP_DIR)

    root = tk.Tk()
    root.title("FileGuard 🛡️")
    root.geometry("560x520")
    root.minsize(520, 480)

    ui_q: "queue.Queue[tuple[str, queue.Queue]]" = queue.Queue()
    state = {"proc": None}

    # ---- cross-thread prompt (worker asks, main thread shows dialog) ----
    def _pump_dialogs():
        try:
            while True:
                prompt, rq = ui_q.get_nowait()
                ans = simpledialog.askstring("FileGuard", prompt, parent=root, show="*")
                rq.put(ans)
        except queue.Empty:
            pass
        root.after(200, _pump_dialogs)

    def ask_main(prompt: str) -> str:
        rq: "queue.Queue[str]" = queue.Queue()
        ui_q.put((prompt, rq))
        return rq.get() or ""

    # ---- notebook ----
    nb = ttk.Notebook(root)
    nb.pack(fill="both", expand=True, padx=10, pady=10)
    setup = ttk.Frame(nb)
    control = ttk.Frame(nb)
    nb.add(setup, text="Setup / ដំឡើង")
    nb.add(control, text="Control / ការពារ")

    # ---------- Setup tab ----------
    cfg = config.load_config()
    fields = {}
    rows = [
        ("License Key (FGS...)", "LICENSE_KEY"),
        ("API_ID", "API_ID"),
        ("API_HASH", "API_HASH"),
        ("Phone (+855...)", "PHONE"),
        ("VirusTotal API key (optional)", "VT_API_KEY"),
    ]
    ttk.Label(setup, text="បំពេញព័ត៌មាន រួចចុច Verify & Login",
              font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=12, pady=(12, 6))
    form = ttk.Frame(setup)
    form.pack(fill="x", padx=12)
    for i, (label, key) in enumerate(rows):
        ttk.Label(form, text=label).grid(row=i, column=0, sticky="w", pady=4)
        var = tk.StringVar(value=cfg.get(key, ""))
        show = "*" if key in ("API_HASH",) else ""
        ent = ttk.Entry(form, textvariable=var, width=46, show=show)
        ent.grid(row=i, column=1, sticky="we", pady=4, padx=(8, 0))
        fields[key] = var
    form.columnconfigure(1, weight=1)

    setup_status = ttk.Label(setup, text="", foreground="#888")
    setup_status.pack(anchor="w", padx=12, pady=(8, 0))

    def do_login():
        key = fields["LICENSE_KEY"].get().strip()
        api_id = fields["API_ID"].get().strip()
        api_hash = fields["API_HASH"].get().strip()
        phone = fields["PHONE"].get().strip()
        vt = fields["VT_API_KEY"].get().strip()

        try:
            lic = licensing.verify(key)
        except licensing.LicenseError as e:
            messagebox.showerror("License", f"License មិនត្រឹមត្រូវ៖\n{e}")
            return
        if not (api_id.isdigit() and api_hash and phone):
            messagebox.showerror("Setup", "បំពេញ API_ID (លេខ), API_HASH, Phone ឱ្យគ្រប់។")
            return

        setup_status.config(text="កំពុងចូល Telegram... (មើល dialog សុំ code)")
        login_btn.config(state="disabled")

        def worker():
            import asyncio
            from telethon import TelegramClient
            from telethon.sessions import StringSession

            async def go():
                client = TelegramClient(StringSession(), int(api_id), api_hash)
                await client.start(
                    phone=phone,
                    code_callback=lambda: ask_main("បញ្ចូល code ពី Telegram៖"),
                    password=lambda: ask_main("បញ្ចូល 2FA password (បើមាន)៖"),
                )
                me = await client.get_me()
                s = client.session.save()
                await client.disconnect()
                return me.first_name, s

            try:
                name, session = asyncio.run(go())
            except Exception as e:  # noqa: BLE001
                root.after(0, lambda: messagebox.showerror("Login", f"ចូលបរាជ័យ៖\n{e}"))
                root.after(0, lambda: login_btn.config(state="normal"))
                root.after(0, lambda: setup_status.config(text=""))
                return

            values = {
                "LICENSE_KEY": key, "API_ID": api_id, "API_HASH": api_hash,
                "PHONE": phone, "SESSION_STRING": session,
            }
            if vt:
                values["VT_API_KEY"] = vt
                values["VT_SCAN"] = "true"
            config.save_config(values)

            def done():
                login_btn.config(state="normal")
                setup_status.config(text=f"✅ ចូលជោគជ័យ៖ {name} | License៖ {lic.customer} "
                                         f"(នៅសល់ {lic.days_left} ថ្ងៃ)")
                messagebox.showinfo("រួចរាល់", "ដំឡើងជោគជ័យ! ចូលទៅ tab 'Control' ដើម្បីចាប់ផ្ដើម។")
                nb.select(control)
                refresh_control()
            root.after(0, done)

        threading.Thread(target=worker, daemon=True).start()

    login_btn = ttk.Button(setup, text="Verify & Login", command=do_login)
    login_btn.pack(anchor="w", padx=12, pady=12)

    # ---------- Control tab ----------
    status_var = tk.StringVar(value="⛔ បិទ (Stopped)")
    lic_var = tk.StringVar(value="")
    ttk.Label(control, textvariable=status_var, font=("Segoe UI", 12, "bold")).pack(
        anchor="w", padx=12, pady=(12, 2))
    ttk.Label(control, textvariable=lic_var, foreground="#888").pack(anchor="w", padx=12)

    btns = ttk.Frame(control)
    btns.pack(anchor="w", padx=12, pady=8)
    log = tk.Text(control, height=16, wrap="word", bg="#101418", fg="#cfe",
                  insertbackground="#cfe")
    log.pack(fill="both", expand=True, padx=12, pady=(4, 12))

    def append_log(line: str):
        log.insert("end", line)
        log.see("end")

    def _guard_cmd():
        if getattr(sys, "frozen", False):
            return [sys.executable, "--run-guard"]
        return [sys.executable, os.path.join(APP_DIR, "gui.py"), "--run-guard"]

    def _reader(proc):
        for line in iter(proc.stdout.readline, ""):
            root.after(0, append_log, line)
        root.after(0, lambda: status_var.set("⛔ បិទ (Stopped)"))

    def start_guard():
        if state["proc"] and state["proc"].poll() is None:
            return
        if not config.is_configured():
            messagebox.showwarning("Setup", "សូមដំឡើង (Setup) និង login មុនសិន។")
            nb.select(setup)
            return
        log.delete("1.0", "end")
        try:
            proc = subprocess.Popen(
                _guard_cmd(), cwd=APP_DIR, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, bufsize=1,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except Exception as e:  # noqa: BLE001
            messagebox.showerror("Start", f"ចាប់ផ្ដើមបរាជ័យ៖\n{e}")
            return
        state["proc"] = proc
        status_var.set("🛡️ កំពុងការពារ (Running)")
        threading.Thread(target=_reader, args=(proc,), daemon=True).start()

    def stop_guard():
        p = state["proc"]
        if p and p.poll() is None:
            p.terminate()
        status_var.set("⛔ បិទ (Stopped)")

    ttk.Button(btns, text="▶ Start", command=start_guard).pack(side="left")
    ttk.Button(btns, text="⏹ Stop", command=stop_guard).pack(side="left", padx=8)

    def refresh_control():
        key = config.load_config().get("LICENSE_KEY", "")
        try:
            lic = licensing.verify(key)
            lic_var.set(f"License៖ {lic.customer} · ផុតកំណត់ {lic.expires} "
                        f"(នៅសល់ {lic.days_left} ថ្ងៃ)")
        except Exception:  # noqa: BLE001
            lic_var.set("License៖ មិនទាន់ setup (FREE mode)")

    def on_close():
        stop_guard()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)
    refresh_control()
    if config.is_configured():
        nb.select(control)
    root.after(200, _pump_dialogs)
    root.mainloop()


def main() -> None:
    if "--run-guard" in sys.argv:
        _run_guard()
    else:
        _launch_gui()


if __name__ == "__main__":
    main()
