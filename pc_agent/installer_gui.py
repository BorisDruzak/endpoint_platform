"""Desktop progress and diagnostics for the native installer."""
import queue
import threading
import tkinter as tk
from tkinter import font, ttk

from pc_agent.installer_progress import Progress, observe_progress


from pc_agent.installer_messages import (
    ATTENTION_STATUSES, DETAIL_LABELS, STAGE_LABELS, STATUS_LABELS, SUCCESS_STATUSES, progress_line,
)


_ACTIONS = {"install": "Установка", "upgrade": "Обновление", "repair": "Восстановление"}


class GuiUnavailable(RuntimeError):
    """The desktop window could not be opened."""


def _fallback_result(code: int) -> Progress:
    status = {0: "COMPLETED", 126: "AUTHORIZATION_CANCELLED", 127: "AUTHORIZATION_FAILED"}
    return Progress("SETUP", status.get(code, "FAILED"), code, terminal=True)


def run_dialog(run, *, diagnostics: str, actions=()) -> int:
    """Run the native owner in a worker while Tk handles only presentation."""
    try:
        root = tk.Tk()
    except tk.TclError as error:
        raise GuiUnavailable from error

    root.title("Установка Endpoint Agent")
    root.geometry("700x480")
    root.minsize(570, 400)
    frame = ttk.Frame(root, padding=24)
    frame.pack(fill="both", expand=True)
    frame.columnconfigure(0, weight=1)
    frame.rowconfigure(5, weight=1)
    heading_font = font.nametofont("TkDefaultFont").copy()
    heading_font.configure(size=18, weight="bold")
    heading = ttk.Label(frame, text="Установка Endpoint Agent", font=heading_font)
    heading.grid(row=0, column=0, sticky="w")
    status = ttk.Label(frame, text="Готов к запуску", wraplength=560)
    status.grid(row=1, column=0, sticky="ew", pady=(8, 12))
    progress = ttk.Progressbar(frame, mode="indeterminate")
    progress.grid(row=2, column=0, sticky="ew")

    choices = tuple(_ACTIONS[action] for action in actions)
    operation = ttk.Combobox(frame, values=choices, state="readonly", width=22)
    if choices:
        operation.current(0)
        operation.grid(row=3, column=0, sticky="w", pady=(12, 0))

    ttk.Label(frame, text="Журнал установки").grid(row=4, column=0, sticky="w", pady=(16, 5))
    log_frame = ttk.Frame(frame)
    log_frame.grid(row=5, column=0, sticky="nsew")
    log_frame.rowconfigure(0, weight=1)
    log_frame.columnconfigure(0, weight=1)
    log = tk.Text(log_frame, height=8, width=48, wrap="word", state="disabled", padx=8, pady=6)
    scroll = ttk.Scrollbar(log_frame, orient="vertical", command=log.yview)
    log.configure(yscrollcommand=scroll.set)
    log.grid(row=0, column=0, sticky="nsew")
    scroll.grid(row=0, column=1, sticky="ns")

    ttk.Label(frame, text=diagnostics, wraplength=500).grid(
        row=6, column=0, sticky="ew", pady=(7, 0)
    )
    buttons = ttk.Frame(frame)
    buttons.grid(row=7, column=0, sticky="ew", pady=(14, 0))
    events: queue.Queue[Progress | int] = queue.Queue()
    result = 0
    busy = False
    terminal = None

    def close():
        if not busy:
            root.destroy()

    def copy_log():
        root.clipboard_clear()
        root.clipboard_append(log.get("1.0", "end-1c"))

    def append_log(event):
        log.configure(state="normal")
        log.insert("end", progress_line(event) + "\n")
        log.see("end")
        log.configure(state="disabled")
        copy_button.state(["!disabled"])

    def finish(code):
        nonlocal busy, result
        result, busy = code, False
        progress.stop()
        event = terminal
        if event is None or event.code != code:
            event = _fallback_result(code)
            append_log(event)
        if event.status in SUCCESS_STATUSES:
            progress.configure(mode="determinate", value=100)
        color = "#17613c"
        if event.status not in SUCCESS_STATUSES:
            color = "#815000" if event.status in ATTENTION_STATUSES else "#a12222"
        message = STATUS_LABELS.get(event.status, "Установка Endpoint Agent не завершена")
        hint = DETAIL_LABELS.get(event.detail)
        text = f"{message} · код {code}"
        if hint:
            text = f"{text}\n{hint}"
        status.configure(text=text, foreground=color)
        close_button.state(["!disabled"])
        close_button.focus_set()

    def poll():
        nonlocal terminal
        while not events.empty():
            event = events.get_nowait()
            if isinstance(event, int):
                finish(event)
                return
            append_log(event)
            if event.terminal:
                terminal = event
            else:
                status.configure(text=STATUS_LABELS.get(event.status, STAGE_LABELS[event.stage]))
        root.after(100, poll)

    def start():
        nonlocal busy
        action = actions[operation.current()] if choices else None
        busy = True
        start_button.state(["disabled"])
        close_button.state(["disabled"])
        operation.state(["disabled"])
        progress.start(16)

        def worker():
            try:
                with observe_progress(events.put):
                    code = run(action)
            except Exception:
                code = 1
                events.put(Progress("SETUP", "START_FAILED", code, terminal=True))
            events.put(code)

        threading.Thread(target=worker, name="endpoint-setup").start()
        root.after(100, poll)

    copy_button = ttk.Button(buttons, text="Копировать журнал", command=copy_log, state="disabled")
    copy_button.pack(side="left")
    close_button = ttk.Button(buttons, text="Закрыть", command=close)
    close_button.pack(side="right")
    start_button = ttk.Button(buttons, text="Начать", command=start)
    if choices:
        start_button.pack(side="right", padx=(0, 8))
        start_button.focus_set()
    else:
        root.after_idle(start)

    root.protocol("WM_DELETE_WINDOW", close)
    root.mainloop()
    return result
