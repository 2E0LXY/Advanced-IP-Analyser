"""The Servers page: a Tk view over ``remote_servers``.

Network work runs in background threads. Results return through a queue that only
the Tk main thread reads, so widgets are never touched from a worker.
"""

from __future__ import annotations

import ipaddress
import posixpath
import queue
import threading
import tkinter as tk
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

from .actions import open_ssh_terminal, wake
from .network import broadcasts_for_host
from .remote_servers import (
    CONTAINER_ACTIONS,
    NOT_AVAILABLE,
    OS_NAMES,
    SNIPPET_PARALLELISM,
    RemoteError,
    Sample,
    ServerProfile,
    ServerStore,
    Snippet,
    SshClient,
    format_bytes,
    format_load,
    format_percent,
    format_rate,
    format_uptime,
    format_usage,
    validate_command,
)

BACKGROUND = "#0d1b29"
PANEL = "#152535"
BORDER = "#294155"
TEXT = "#e8f1fc"
MUTED = "#9fb4ca"
DEFAULT_GROUP = "Ungrouped"


def clean(value: object) -> str:
    """Strip control characters (including terminal escapes) from server-supplied text."""
    return "".join(char for char in str(value)
                   if char in "\n\t" or not (ord(char) < 32 or 127 <= ord(char) < 160))


def _tree(parent: tk.Misc, columns: tuple, height: int = 6, **options) -> ttk.Treeview:
    """A table with a vertical scrollbar; ``columns`` holds (key, heading, width)."""
    frame = ttk.Frame(parent)
    frame.pack(fill="both", expand=True)
    table = ttk.Treeview(frame, columns=[item[0] for item in columns], show="headings",
                         height=height, **options)
    for key, heading, width in columns:
        table.heading(key, text=heading)
        table.column(key, width=width, minwidth=40, anchor="w")
    scroll = ttk.Scrollbar(frame, orient="vertical", command=table.yview)
    table.configure(yscrollcommand=scroll.set)
    scroll.pack(side="right", fill="y")
    table.pack(side="left", fill="both", expand=True)
    return table


def _fill(table: ttk.Treeview, rows: list[tuple]) -> None:
    selected = set(table.selection())
    table.delete(*table.get_children())
    for index, row in enumerate(rows):
        table.insert("", "end", iid=str(index), values=[clean(value) for value in row])
    table.selection_set([item for item in selected if table.exists(item)])


def _text(parent: tk.Misc, height: int, **options) -> tk.Text:
    frame = ttk.Frame(parent)
    frame.pack(fill="both", expand=True)
    widget = tk.Text(frame, height=height, width=40, bg="#101f2e", fg=TEXT, insertbackground=TEXT,
                     relief="flat", wrap="word", font=("Consolas", 9), **options)
    scroll = ttk.Scrollbar(frame, orient="vertical", command=widget.yview)
    widget.configure(yscrollcommand=scroll.set)
    scroll.pack(side="right", fill="y")
    widget.pack(side="left", fill="both", expand=True)
    return widget


class _Dialog(tk.Toplevel):
    def __init__(self, parent: tk.Misc, title: str):
        super().__init__(parent, bg=BACKGROUND)
        self.title(title)
        self.transient(parent.winfo_toplevel())
        self.result = None
        self.body = ttk.Frame(self, padding=14)
        self.body.pack(fill="both", expand=True)
        self.bind("<Escape>", lambda _event: self.destroy())

    def buttons(self, label: str, accept: Callable[[], None]) -> None:
        row = ttk.Frame(self, padding=(14, 0, 14, 14))
        row.pack(fill="x", side="bottom", before=self.body)
        ttk.Button(row, text="Cancel", command=self.destroy).pack(side="right")
        ttk.Button(row, text=label, style="Accent.TButton", command=accept).pack(side="right", padx=(0, 8))

    def show(self):
        self.wait_visibility()
        self.grab_set()
        self.wait_window()
        return self.result


class ProfileDialog(_Dialog):
    FIELDS = (("name", "Name"), ("host", "Host name or address"), ("port", "SSH port"),
              ("username", "Username"), ("identity_file", "Identity file (optional)"),
              ("group", "Group (optional)"), ("mac", "MAC for Wake-on-LAN (optional)"))

    def __init__(self, parent: tk.Misc, initial: dict):
        super().__init__(parent, "Server profile")
        self.values = {key: tk.StringVar(value=str(initial.get(key, 22 if key == "port" else "")))
                       for key, _ in self.FIELDS}
        for row, (key, label) in enumerate(self.FIELDS):
            ttk.Label(self.body, text=label).grid(row=row, column=0, sticky="w", pady=3, padx=(0, 10))
            ttk.Entry(self.body, textvariable=self.values[key], width=42).grid(row=row, column=1, sticky="ew")
        ttk.Button(self.body, text="Browse…", command=self._browse).grid(row=4, column=2, padx=(6, 0))
        ttk.Label(self.body, text="Login uses your SSH key or agent. Passwords are never stored.").grid(
            row=len(self.FIELDS), column=0, columnspan=3, sticky="w", pady=(10, 0))
        self.buttons("Save", self._accept)

    def _browse(self) -> None:
        path = filedialog.askopenfilename(parent=self, initialdir=str(Path.home() / ".ssh"))
        if path:
            self.values["identity_file"].set(path)

    def _accept(self) -> None:
        try:
            self.result = ServerProfile(**{key: value.get() for key, value in self.values.items()})
        except ValueError as error:
            messagebox.showerror("Cannot save server", str(error), parent=self)
            return
        self.destroy()


class SnippetDialog(_Dialog):
    def __init__(self, parent: tk.Misc, snippet: Snippet | None):
        super().__init__(parent, "Snippet")
        self.name_var = tk.StringVar(value=snippet.name if snippet else "")
        self.group_var = tk.StringVar(value=snippet.group if snippet else "")
        for label, variable in (("Name", self.name_var), ("Group (optional)", self.group_var)):
            ttk.Label(self.body, text=label).pack(anchor="w")
            ttk.Entry(self.body, textvariable=variable, width=60).pack(fill="x", pady=(2, 8))
        ttk.Label(self.body, text="Command").pack(anchor="w")
        self.command = _text(self.body, 8)
        if snippet:
            self.command.insert("1.0", snippet.command)
        self.buttons("Save", self._accept)

    def _accept(self) -> None:
        try:
            self.result = Snippet(self.name_var.get(), self.command.get("1.0", "end"), self.group_var.get())
        except ValueError as error:
            messagebox.showerror("Cannot save snippet", str(error), parent=self)
            return
        self.destroy()


class ConfirmDialog(_Dialog):
    """A confirmation whose details stay readable however long they are."""

    def __init__(self, parent: tk.Misc, title: str, details: str, action: str):
        super().__init__(parent, title)
        self.details = _text(self.body, 14)
        self.details.insert("1.0", details)
        self.details.configure(state="disabled")
        self.buttons(action, self._accept)

    def _accept(self) -> None:
        self.result = True
        self.destroy()


class PickerDialog(_Dialog):
    def __init__(self, parent: tk.Misc, labels: list[str]):
        super().__init__(parent, "Add from scan results")
        self.listbox = tk.Listbox(self.body, width=60, height=14)
        self.listbox.pack(fill="both", expand=True)
        for label in labels:
            self.listbox.insert("end", clean(label))
        self.listbox.selection_set(0)
        self.buttons("Choose", self._accept)

    def _accept(self) -> None:
        chosen = self.listbox.curselection()
        if chosen:
            self.result = chosen[0]
        self.destroy()


class RemoteServersView(tk.Frame):
    """Profiles on the left; monitoring, overview, containers and snippets on the right."""

    def __init__(self, parent: tk.Misc, *, client: SshClient | None = None,
                 store: ServerStore | None = None, scan_hosts: Callable[[], list] | None = None,
                 networks: Callable[[], list] | None = None):
        super().__init__(parent, bg=BACKGROUND)
        self.client = client or SshClient()
        self.store = store or ServerStore()
        self.scan_hosts = scan_hosts or (lambda: [])
        self.networks = networks or (lambda: [])
        self.events: queue.Queue = queue.Queue()
        self.monitor_stop: threading.Event | None = None
        self.monitor_target: str | None = None
        self.active = True
        self.busy: set[str] = set()
        self.containers: list = []
        self.container_server: str | None = None
        self.sftp_windows: list[SftpWindow] = []
        self._closed = False
        load_error = ""
        try:
            self.store.load()
        except (OSError, ValueError) as error:
            load_error = f"Saved servers could not be loaded ({error}). Changes are disabled."
        self.read_only = bool(load_error)
        self._build()
        self.refresh_servers()
        self.refresh_snippets()
        if load_error:
            self.set_status(load_error)
        self.bind("<Destroy>", self._on_destroy)
        self._poll_id = self.after(100, self._drain_events)

    # layout -----------------------------------------------------------------

    def _build(self) -> None:
        header = tk.Frame(self, bg=BACKGROUND, padx=10, pady=4)
        header.pack(fill="x")
        tk.Label(header, text="Servers", bg=BACKGROUND, fg=TEXT,
                 font=("Segoe UI", 18, "bold")).pack(side="left")
        tk.Label(header, text="Monitor and manage your own servers over SSH. Key or agent login only.",
                 bg=BACKGROUND, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(12, 0))
        toolbar = ttk.Frame(self, padding=(10, 2))
        toolbar.pack(fill="x")
        for label, command in (("Add…", self.add_server), ("Edit…", self.edit_server),
                               ("Remove", self.remove_server), ("Add from scan…", self.add_from_scan),
                               ("Verify host key", self.verify_host_key),
                               ("Open terminal", self.open_terminal), ("Files (SFTP)", self.open_sftp),
                               ("Wake", self.wake_server)):
            ttk.Button(toolbar, text=label, command=command).pack(side="left", padx=(0, 6))
        self.status = tk.Label(self, text="Add a server, then verify its host key before connecting.",
                               bg=BACKGROUND, fg=MUTED, anchor="w", justify="left", font=("Segoe UI", 9))
        self.status.pack(side="bottom", fill="x", padx=10, pady=(0, 6))
        self.status.bind("<Configure>", lambda event: self.status.configure(wraplength=event.width - 8))
        body = ttk.Panedwindow(self, orient="horizontal")
        body.pack(fill="both", expand=True, padx=10, pady=6)
        left = ttk.Frame(body)
        body.add(left, weight=1)
        self.server_tree = ttk.Treeview(left, show="tree", selectmode="extended", height=8)
        self.server_tree.column("#0", width=210, minwidth=150)
        self.server_tree.pack(fill="both", expand=True)
        self.server_tree.bind("<<TreeviewSelect>>", self._selection_changed)
        self.tabs = ttk.Notebook(body)
        body.add(self.tabs, weight=5)
        self.pages = {}
        for name in ("Monitor", "Overview", "Containers", "Snippets"):
            self.pages[name] = ttk.Frame(self.tabs, padding=8)
            self.tabs.add(self.pages[name], text=name)
        self._build_monitor(self.pages["Monitor"])
        self._build_overview(self.pages["Overview"])
        self._build_containers(self.pages["Containers"])
        self._build_snippets(self.pages["Snippets"])

    def _build_monitor(self, page: ttk.Frame) -> None:
        row = ttk.Frame(page)
        row.pack(fill="x")
        self.monitor_button = ttk.Button(row, text="Start monitoring", style="Accent.TButton",
                                         command=self.toggle_monitor)
        self.monitor_button.pack(side="left")
        self.monitor_title = ttk.Label(row, text="Select a server.")
        self.monitor_title.pack(side="left", padx=(10, 0))
        cards = tk.Frame(page, bg=BACKGROUND)
        cards.pack(fill="x", pady=6)
        self.metrics: dict[str, tk.Label] = {}
        names = (("cpu", "CPU"), ("load", "Load"), ("uptime", "Uptime"),
                 ("memory", "Memory"), ("swap", "Swap"), ("tcp", "TCP connections"))
        for index, (key, label) in enumerate(names):
            row_number, column = divmod(index, 3)
            cards.columnconfigure(column, weight=1, uniform="server-metric")
            card = tk.Frame(cards, bg=PANEL, highlightbackground=BORDER, highlightthickness=1,
                            padx=8, pady=3)
            card.grid(row=row_number, column=column, sticky="nsew", padx=2, pady=2)
            tk.Label(card, text=label, bg=PANEL, fg=MUTED, font=("Segoe UI", 8)).pack(anchor="w")
            value = tk.Label(card, text="—", bg=PANEL, fg=TEXT, anchor="w", justify="left",
                             font=("Segoe UI", 10, "bold"), width=1)
            value.pack(fill="x")
            value.bind("<Configure>", lambda event: event.widget.configure(wraplength=event.width))
            self.metrics[key] = value
        self.cores = ttk.Label(page, text="Per core: —")
        self.cores.pack(fill="x")
        self.cores.bind("<Configure>", lambda event: self.cores.configure(wraplength=event.width))
        tables = ttk.Notebook(page)
        tables.pack(fill="both", expand=True, pady=(6, 0))
        process_page, disk_page, network_page = ttk.Frame(tables), ttk.Frame(tables), ttk.Frame(tables)
        for frame, label in ((process_page, "Top processes"), (disk_page, "Disks"), (network_page, "Network")):
            tables.add(frame, text=label)
        self.process_table = _tree(process_page, (("pid", "PID", 70), ("user", "User", 90),
                                                  ("cpu", "CPU", 70), ("memory", "Memory", 90),
                                                  ("name", "Process", 260)), 4)
        self.disk_table = _tree(disk_page, (("mount", "Mount", 150), ("usage", "Used of total", 220),
                                            ("read", "Read rate", 100), ("write", "Write rate", 100)), 4)
        self.network_table = _tree(network_page, (("name", "Interface", 130), ("rx", "In", 100),
                                                  ("tx", "Out", 100), ("rxt", "In total", 100),
                                                  ("txt", "Out total", 100)), 4)

    def _build_overview(self, page: ttk.Frame) -> None:
        self.overview_button = ttk.Button(page, text="Refresh all servers", style="Accent.TButton",
                                          command=self.refresh_overview)
        self.overview_button.pack(anchor="w", pady=(0, 6))
        self.overview_table = _tree(page, (("name", "Server", 110), ("os", "OS", 65), ("cpu", "CPU", 60),
                                           ("memory", "Memory", 75), ("load", "Load", 110),
                                           ("uptime", "Uptime", 90), ("disk", "Root disk", 80),
                                           ("state", "Status", 220)), 10)
        sideways = ttk.Scrollbar(page, orient="horizontal", command=self.overview_table.xview)
        self.overview_table.configure(xscrollcommand=sideways.set)
        sideways.pack(fill="x")

    def _build_containers(self, page: ttk.Frame) -> None:
        row = ttk.Frame(page)
        row.pack(fill="x", pady=(0, 6))
        ttk.Button(row, text="List containers", style="Accent.TButton",
                   command=self.list_containers).pack(side="left")
        for action in CONTAINER_ACTIONS:
            ttk.Button(row, text=action.title(),
                       command=lambda chosen=action: self.container_action(chosen)).pack(side="left", padx=(6, 0))
        self.container_table = _tree(page, (("name", "Name", 140), ("image", "Image", 180),
                                            ("state", "State", 80), ("status", "Status", 170),
                                            ("engine", "Engine", 60), ("id", "ID", 110)), 10,
                                     selectmode="browse")

    def _build_snippets(self, page: ttk.Frame) -> None:
        row = ttk.Frame(page)
        row.pack(fill="x", pady=(0, 6))
        ttk.Button(row, text="New…", command=self.add_snippet).pack(side="left")
        ttk.Button(row, text="Edit…", command=self.edit_snippet).pack(side="left", padx=(6, 0))
        ttk.Button(row, text="Delete", command=self.delete_snippet).pack(side="left", padx=(6, 0))
        ttk.Button(row, text="Run on selected servers…", style="Accent.TButton",
                   command=self.run_snippet).pack(side="left", padx=(6, 0))
        ttk.Label(row, text="Ctrl+click servers to pick several.").pack(side="left", padx=(10, 0))
        holder = ttk.Frame(page)
        holder.pack(fill="x")
        self.snippet_table = _tree(holder, (("group", "Group", 100), ("name", "Name", 140),
                                            ("command", "Command", 360)), 4, selectmode="browse")
        ttk.Label(page, text="Output").pack(anchor="w", pady=(6, 2))
        self.output = _text(page, 6)
        self.output.configure(state="disabled")

    # plumbing ---------------------------------------------------------------

    def set_status(self, message: str) -> None:
        self.status.configure(text=clean(message))

    def confirm(self, title: str, details: str, action: str = "Confirm") -> bool:
        return bool(ConfirmDialog(self, title, details, action).show())

    def submit(self, key: str, work: Callable[[], object], done: Callable[[object], None],
               failed: Callable[[Exception], None] | None = None) -> bool:
        """Run ``work`` in a thread; one job per key at a time."""
        if key in self.busy:
            self.set_status("That operation is still running.")
            return False
        self.busy.add(key)

        def worker():
            try:
                value = work()
            except Exception as error:  # every failure must release the key and be shown
                self.events.put(("failed", key, failed, error))
            else:
                self.events.put(("done", key, done, value))

        threading.Thread(target=worker, daemon=True).start()
        return True

    def process_events(self) -> None:
        while True:
            try:
                kind, key, callback, value = self.events.get_nowait()
            except queue.Empty:
                return
            if kind == "call":
                callback(value)
                continue
            self.busy.discard(key)
            if callback is not None:
                callback(value)
            if kind == "failed" and callback is None:
                self.set_status(str(value))

    def _drain_events(self) -> None:
        try:
            self.process_events()
        finally:
            if not self._closed:
                self._poll_id = self.after(100, self._drain_events)

    def _on_destroy(self, event) -> None:
        if event.widget is self:
            self.shutdown()

    def shutdown(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self.monitor_stop:
            self.monitor_stop.set()
        try:
            self.after_cancel(self._poll_id)
        except tk.TclError:
            pass
        self.client.close()

    def set_active(self, active: bool) -> None:
        """Monitoring pauses while the page is hidden and resumes when it returns."""
        if active == self.active:
            return
        self.active = active
        if self.monitor_target is None:
            return
        if not active and self.monitor_stop:
            self.monitor_stop.set()
        elif active:
            profile = self.store.find(self.monitor_target)
            if profile:
                self._launch_monitor(profile)

    # profiles ---------------------------------------------------------------

    def refresh_servers(self, select: str | None = None) -> None:
        self.server_tree.delete(*self.server_tree.get_children())
        self._server_items: dict[str, str] = {}
        groups: dict[str, str] = {}
        for index, profile in enumerate(self.store.servers):
            group = profile.group or DEFAULT_GROUP
            if group not in groups:
                groups[group] = self.server_tree.insert("", "end", text=clean(group), open=True)
            item = self.server_tree.insert(groups[group], "end", iid=f"server-{index}",
                                           text=clean(profile.name))
            self._server_items[item] = profile.name
            if profile.name == select:
                self.server_tree.selection_set(item)

    def selected_profiles(self) -> list[ServerProfile]:
        names = []
        for item in self.server_tree.selection():
            for entry in (self.server_tree.get_children(item) or (item,)):
                name = self._server_items.get(entry)
                if name and name not in names:
                    names.append(name)
        return [profile for name in names if (profile := self.store.find(name))]

    def selected_profile(self) -> ServerProfile | None:
        chosen = self.selected_profiles()
        if len(chosen) != 1:
            self.set_status("Select one server first.")
            return None
        return chosen[0]

    def _selection_changed(self, _event=None) -> None:
        chosen = self.selected_profiles()
        name = chosen[0].name if len(chosen) == 1 else None
        if self.monitor_target and name != self.monitor_target:
            self.stop_monitor()
        if self.monitor_target is None:
            self._clear_sample()
            self.monitor_title.configure(text=f"{chosen[0].name} · {chosen[0].target}" if name else
                                         "Select a server.")
        if self.container_server != name:
            self.containers, self.container_server = [], None
            _fill(self.container_table, [])

    def _writable(self) -> bool:
        if self.read_only:
            self.set_status("The saved servers file could not be loaded; changes are disabled.")
        return not self.read_only

    def _save_profile(self, profile: ServerProfile, replacing: str | None = None) -> None:
        try:
            self.store.put_server(profile, replacing)
        except (OSError, ValueError) as error:
            messagebox.showerror("Cannot save server", str(error), parent=self)
            return
        self.stop_monitor()
        self.refresh_servers(profile.name)
        self.set_status(f"Saved {profile.name}. Use 'Verify host key' before the first connection.")

    def add_server(self, initial: dict | None = None) -> None:
        if self._writable():
            profile = ProfileDialog(self, initial or {}).show()
            if profile:
                self._save_profile(profile)

    def edit_server(self) -> None:
        current = self.selected_profile()
        if current and self._writable():
            profile = ProfileDialog(self, current.__dict__).show()
            if profile:
                self._save_profile(profile, current.name)

    def remove_server(self) -> None:
        current = self.selected_profile()
        if not current or not self._writable():
            return
        if not self.confirm("Remove server", f"Remove the saved profile {current.name} "
                            f"({current.target})?\nThe server and known_hosts are not changed.", "Remove"):
            return
        try:
            self.store.delete_server(current.name)
        except OSError as error:
            messagebox.showerror("Cannot remove server", str(error), parent=self)
            return
        self.stop_monitor()
        self.refresh_servers()
        self._selection_changed()

    def add_from_scan(self) -> None:
        hosts = list(self.scan_hosts())
        if not hosts:
            self.set_status("No scan results yet. Run a Network Scan first.")
            return
        index = 0
        if len(hosts) > 1:
            index = PickerDialog(self, [f"{host.address}  {host.hostname}" for host in hosts]).show()
        if index is None:
            return
        host = hosts[index]
        self.add_server({"name": clean(host.hostname or host.address)[:80], "host": host.address,
                         "mac": host.mac})

    # host key, terminal, wake -----------------------------------------------

    def verify_host_key(self) -> None:
        profile = self.selected_profile()
        if not profile:
            return
        self.set_status(f"Fetching the host key of {profile.name}…")
        self.submit("hostkey", lambda: self.client.check_host_key(profile),
                    lambda report: self._show_host_key(profile, report))

    def _show_host_key(self, profile: ServerProfile, report) -> None:
        keys = "\n".join(f"{key.key_type}\n    {key.fingerprint}" for key in report.keys)
        details = f"{profile.name} ({report.token})\n\n{report.message}\n\n{keys}"
        self.set_status(report.message)
        if report.status == "new":
            if self.confirm("Verify host key", f"{details}\n\nAdd these keys to {report.known_hosts}?",
                            "Trust these keys"):
                self.submit("hostkey", lambda: self.client.trust_host_key(profile, report),
                            lambda _value: self.set_status(f"Host key added to {report.known_hosts}."))
            else:
                self.set_status("Host key not added.")
        elif report.status == "trusted":
            messagebox.showinfo("Host key already trusted", details, parent=self)
        else:
            messagebox.showwarning("Host key refused", details, parent=self)

    def open_terminal(self) -> None:
        profile = self.selected_profile()
        if not profile:
            return
        try:
            open_ssh_terminal(profile.host, profile.port, profile.username, profile.identity_file)
        except (OSError, RuntimeError, ValueError) as error:
            messagebox.showerror("Cannot open terminal", str(error), parent=self)
            return
        self.set_status(f"Opened a terminal for {profile.name}.")

    def wake_server(self) -> None:
        profile = self.selected_profile()
        if not profile:
            return
        if not profile.mac:
            self.set_status("Add a MAC address to this profile to use Wake-on-LAN.")
            return
        if not self.confirm("Wake server", f"Send Wake-on-LAN to {profile.name} ({profile.mac})?", "Wake"):
            return
        try:
            try:
                ipaddress.ip_address(profile.host)
                targets = broadcasts_for_host(profile.host, self.networks()) or ["255.255.255.255"]
            except ValueError:
                targets = ["255.255.255.255"]
            for broadcast in targets:
                wake(profile.mac, broadcast)
        except (OSError, ValueError) as error:
            messagebox.showerror("Wake-on-LAN failed", str(error), parent=self)
            return
        self.set_status(f"Wake-on-LAN packet sent for {profile.name}.")

    def open_sftp(self) -> None:
        profile = self.selected_profile()
        if profile:
            self.sftp_windows = [item for item in self.sftp_windows if item.winfo_exists()]
            self.sftp_windows.append(SftpWindow(self, profile))

    # monitoring -------------------------------------------------------------

    def toggle_monitor(self) -> None:
        if self.monitor_target:
            self.stop_monitor()
            self.set_status("Monitoring stopped.")
            return
        profile = self.selected_profile()
        if profile:
            self._clear_sample()
            self.monitor_target = profile.name
            self.monitor_button.configure(text="Stop monitoring")
            self.set_status(f"Connecting to {profile.name}…")
            self._launch_monitor(profile)

    def _launch_monitor(self, profile: ServerProfile) -> None:
        stop = self.monitor_stop = threading.Event()

        def post(callback, value):
            self.events.put(("call", None, callback, value))

        def show(sample):
            if stop is self.monitor_stop and not stop.is_set():
                self.show_sample(profile, sample)

        def failed(error):
            if stop is self.monitor_stop and not stop.is_set():
                self.stop_monitor()
                self.set_status(str(error))

        def worker():
            try:
                for sample in self.client.monitor(profile, stop):
                    if stop.is_set():
                        break
                    post(show, sample)
            except Exception as error:  # surfaced on the page
                post(failed, error)

        threading.Thread(target=worker, daemon=True).start()

    def stop_monitor(self) -> None:
        if self.monitor_stop:
            self.monitor_stop.set()
        self.monitor_stop = self.monitor_target = None
        self.monitor_button.configure(text="Start monitoring")

    def _clear_sample(self) -> None:
        for label in self.metrics.values():
            label.configure(text="—")
        self.cores.configure(text="Per core: —")
        for table in (self.process_table, self.disk_table, self.network_table):
            _fill(table, [])

    def show_sample(self, profile: ServerProfile, sample: Sample) -> None:
        self.monitor_title.configure(
            text=f"{profile.name} · {OS_NAMES.get(sample.os_kind, sample.os_kind)} · live")
        tcp = NOT_AVAILABLE if sample.tcp is None else ", ".join(
            f"{name.replace('_', ' ').lower()} {count}" for name, count in
            sorted(sample.tcp.items(), key=lambda item: -item[1])[:4])
        for key, value in (("cpu", format_percent(sample.cpu_percent)), ("load", format_load(sample.load)),
                           ("uptime", format_uptime(sample.uptime)),
                           ("memory", format_usage(sample.mem_used, sample.mem_total)),
                           ("swap", format_usage(sample.swap_used, sample.swap_total)), ("tcp", tcp)):
            self.metrics[key].configure(text=clean(value))
        self.cores.configure(text="Per core: " + ("   ".join(
            f"{index}: {format_percent(value)}" for index, value in enumerate(sample.core_percent))
            or NOT_AVAILABLE))
        _fill(self.process_table, [
            (item.pid, item.user or NOT_AVAILABLE, format_percent(item.cpu),
             format_bytes(item.rss) if item.rss is not None else format_percent(item.memory), item.name)
            for item in sample.processes or []])
        _fill(self.disk_table, [(disk.mount, format_usage(disk.used, disk.total),
                                 format_rate(disk.read_rate), format_rate(disk.write_rate))
                                for disk in sample.disks])
        _fill(self.network_table, [(item.name, format_rate(item.rx_rate), format_rate(item.tx_rate),
                                    format_bytes(item.rx_total), format_bytes(item.tx_total))
                                   for item in sample.interfaces])
        self.set_status(f"Updated {profile.name}.")

    # overview ---------------------------------------------------------------

    def refresh_overview(self) -> None:
        profiles = list(self.store.servers)
        if not profiles:
            self.set_status("Add a server first.")
            return
        if "overview" in self.busy:
            self.set_status("The overview is still refreshing.")
            return
        _fill(self.overview_table, [(item.name, "", "", "", "", "", "", "Checking…") for item in profiles])

        def show(row):
            index, profile, sample, error = row
            if not self.overview_table.exists(str(index)):
                return
            if sample is None:
                values = [profile.name] + [NOT_AVAILABLE] * 6 + [error]
            else:
                root = next((disk for disk in sample.disks if disk.mount in ("/", "C:")), None)
                memory = (100 * sample.mem_used / sample.mem_total
                          if sample.mem_total and sample.mem_used is not None else None)
                disk = (100 * root.used / root.total
                        if root and root.total and root.used is not None else None)
                values = [profile.name, OS_NAMES.get(sample.os_kind, sample.os_kind),
                          format_percent(sample.cpu_percent), format_percent(memory),
                          format_load(sample.load), format_uptime(sample.uptime), format_percent(disk), "OK"]
            self.overview_table.item(str(index), values=[clean(value) for value in values])

        def one(entry):
            index, profile = entry
            if self._closed:
                return
            try:
                row = (index, profile, self.client.probe(profile), "")
            except Exception as error:  # one unreachable server must not stop the rest
                row = (index, profile, None, str(error))
            self.events.put(("call", None, show, row))

        def work():
            with ThreadPoolExecutor(max_workers=SNIPPET_PARALLELISM) as pool:
                list(pool.map(one, enumerate(profiles)))

        self.submit("overview", work, lambda _value: self.set_status("Overview updated."))

    # containers -------------------------------------------------------------

    def list_containers(self) -> None:
        profile = self.selected_profile()
        if not profile:
            return

        def show(found):
            chosen = self.selected_profiles()
            if [item.name for item in chosen] != [profile.name]:
                return
            self.containers, self.container_server = found, profile.name
            _fill(self.container_table, [(item.name, item.image, item.state, item.status,
                                          item.engine, item.id[:12]) for item in found])
            self.set_status(f"{len(found)} container(s) on {profile.name}.")

        self.set_status(f"Listing containers on {profile.name}…")
        self.submit("containers", lambda: self.client.containers(profile), show)

    def container_action(self, action: str) -> None:
        selection = self.container_table.selection()
        profile = self.store.find(self.container_server) if self.container_server else None
        if not selection or not profile:
            self.set_status("List containers and select one first.")
            return
        container = self.containers[int(selection[0])]
        if not self.confirm(f"{action.title()} container",
                            f"{action.title()} this container?\n\nName: {clean(container.name)}\n"
                            f"ID: {container.id}\nEngine: {container.engine}\n"
                            f"Server: {profile.name} ({profile.target})", action.title()):
            return

        def done(_value):
            self.set_status(f"{action.title()} completed for {container.name}.")
            self.list_containers()

        self.submit("containers", lambda: self.client.container_action(profile, container, action), done)

    # snippets ---------------------------------------------------------------

    def refresh_snippets(self) -> None:
        _fill(self.snippet_table, [(item.group, item.name, item.command.replace("\n", " ⏎ "))
                                   for item in self.store.snippets])

    def selected_snippet(self) -> Snippet | None:
        selection = self.snippet_table.selection()
        if not selection:
            self.set_status("Select a snippet first.")
            return None
        return self.store.snippets[int(selection[0])]

    def _save_snippet(self, snippet: Snippet, replacing: str | None = None) -> None:
        try:
            self.store.put_snippet(snippet, replacing)
        except (OSError, ValueError) as error:
            messagebox.showerror("Cannot save snippet", str(error), parent=self)
        self.refresh_snippets()

    def add_snippet(self) -> None:
        if self._writable():
            snippet = SnippetDialog(self, None).show()
            if snippet:
                self._save_snippet(snippet)

    def edit_snippet(self) -> None:
        current = self.selected_snippet()
        if current and self._writable():
            snippet = SnippetDialog(self, current).show()
            if snippet:
                self._save_snippet(snippet, current.name)

    def delete_snippet(self) -> None:
        current = self.selected_snippet()
        if current and self._writable() and self.confirm(
                "Delete snippet", f"Delete the snippet {current.name}?\n\n{current.command}", "Delete"):
            try:
                self.store.delete_snippet(current.name)
            except OSError as error:
                messagebox.showerror("Cannot delete snippet", str(error), parent=self)
            self.refresh_snippets()

    def run_snippet(self) -> None:
        snippet = self.selected_snippet()
        if not snippet:
            return
        profiles = self.selected_profiles()
        if not profiles:
            self.set_status("Select one or more servers on the left.")
            return
        command = validate_command(snippet.command)
        targets = "\n".join(f"  {item.name} ({item.target})" for item in profiles)
        if not self.confirm("Run command", f"Run this exact command:\n\n{command}\n\n"
                            f"On {len(profiles)} server(s):\n{targets}", "Run"):
            return
        if "snippet" in self.busy:
            self.set_status("A command is still running.")
            return
        self._write_output(f"$ {command}\n", replace=True)

        def show(result):
            if result.timed_out:
                outcome = "timed out"
            elif result.exit_code is None:
                outcome = "not run"
            else:
                outcome = f"exit code {result.exit_code}"
            self._write_output(f"\n=== {result.server}: {outcome} ===\n{result.output.rstrip()}\n")

        self.submit("snippet", lambda: self.client.run_on_servers(
            profiles, command, on_result=lambda result: self.events.put(("call", None, show, result))),
            lambda results: self.set_status(f"Command finished on {len(results)} server(s)."))
        self.set_status(f"Running on {len(profiles)} server(s)…")

    def _write_output(self, text: str, *, replace: bool = False) -> None:
        self.output.configure(state="normal")
        if replace:
            self.output.delete("1.0", "end")
        self.output.insert("end", clean(text))
        self.output.configure(state="disabled")


class SftpWindow(tk.Toplevel):
    """A small remote file browser. Names shown here come from the server and are untrusted."""

    def __init__(self, view: RemoteServersView, profile: ServerProfile):
        super().__init__(view, bg=BACKGROUND)
        self.view, self.profile = view, profile
        self.title(f"Files · {profile.name}")
        self.geometry("820x480")
        self.directory: str | None = None
        self.entries: list = []
        self.key = f"sftp-{id(self)}"
        top = ttk.Frame(self, padding=8)
        top.pack(fill="x")
        ttk.Button(top, text="Up", command=self.up).pack(side="left")
        self.path_var = tk.StringVar()
        path = ttk.Entry(top, textvariable=self.path_var)
        path.pack(side="left", fill="x", expand=True, padx=6)
        path.bind("<Return>", lambda _event: self.load(self.path_var.get()))
        ttk.Button(top, text="Go", command=lambda: self.load(self.path_var.get())).pack(side="left")
        ttk.Button(top, text="Refresh", command=self.refresh).pack(side="left", padx=(6, 0))
        row = ttk.Frame(self, padding=(8, 0, 8, 6))
        row.pack(fill="x")
        for label, command in (("Download…", self.download), ("Upload…", self.upload),
                               ("New folder…", self.mkdir), ("Rename…", self.rename),
                               ("Delete", self.delete)):
            ttk.Button(row, text=label, command=command).pack(side="left", padx=(0, 6))
        self.status = ttk.Label(self, text="Connecting…", padding=(8, 0, 8, 8))
        self.status.pack(side="bottom", fill="x")
        holder = ttk.Frame(self, padding=(8, 0))
        holder.pack(fill="both", expand=True)
        self.table = _tree(holder, (("name", "Name", 330), ("kind", "Type", 60), ("size", "Size", 90),
                                    ("modified", "Modified", 120), ("permissions", "Permissions", 110)),
                           10, selectmode="browse")
        self.table.bind("<Double-1>", lambda _event: self.open_selected())
        self.table.bind("<Return>", lambda _event: self.open_selected())
        self._run(lambda: self._fetch(None))

    def _fetch(self, directory: str | None):
        client = self.view.client
        directory = directory or client.sftp_home(self.profile)
        return directory, client.sftp_list(self.profile, directory)

    def _run(self, work: Callable[[], tuple]) -> None:
        def done(value):
            if self.winfo_exists():
                self.show_listing(*value)

        def failed(error):
            if self.winfo_exists():
                self.status.configure(text=clean(error))

        if self.view.submit(self.key, work, done, failed):
            self.status.configure(text="Working…")
        else:
            self.status.configure(text="Please wait for the current operation to finish.")

    def show_listing(self, directory: str, entries: list) -> None:
        self.directory, self.entries = directory, entries
        self.path_var.set(directory)
        self.table.selection_set([])
        _fill(self.table, [(item.name, item.kind, format_bytes(item.size) if item.kind == "file" else "",
                            item.modified, item.permissions) for item in entries])
        self.status.configure(text=f"{len(entries)} item(s)")

    def load(self, directory: str) -> None:
        if not directory.startswith("/"):
            self.status.configure(text="Enter an absolute remote path.")
            return
        self._run(lambda: self._fetch(directory))

    def refresh(self) -> None:
        self._run(lambda: self._fetch(self.directory))

    def up(self) -> None:
        if self.directory:
            self.load(posixpath.dirname(self.directory.rstrip("/")) or "/")

    def selected(self):
        selection = self.table.selection()
        if not selection:
            self.status.configure(text="Select a file or folder first.")
            return None
        return self.entries[int(selection[0])]

    def open_selected(self) -> None:
        entry = self.selected()
        if entry and entry.kind in ("dir", "link"):
            self.load(posixpath.join(self.directory, entry.name))

    def _change(self, operation: Callable[[str], object]) -> None:
        directory = self.directory

        def work():
            operation(directory)
            return self._fetch(directory)

        self._run(work)

    def _ask_name(self, title: str, initial: str = "") -> str | None:
        return simpledialog.askstring(title, "Name", initialvalue=initial, parent=self)

    def _taken(self, name: str) -> bool:
        return any(item.name == name for item in self.entries)

    def download(self) -> None:
        entry = self.selected()
        if not entry:
            return
        if entry.kind not in ("file", "link"):
            self.status.configure(text="Only files can be downloaded.")
            return
        folder = filedialog.askdirectory(parent=self, title="Download to")
        if not folder:
            return
        if (Path(folder) / entry.name).exists() and not messagebox.askyesno(
                "Replace file", f"Replace the local file {clean(entry.name)}?", parent=self):
            return
        remote = posixpath.join(self.directory, entry.name)
        self._change(lambda _directory: self.view.client.sftp_download(self.profile, remote, Path(folder)))

    def upload(self) -> None:
        if not self.directory:
            return
        source = filedialog.askopenfilename(parent=self, title="Upload file")
        if not source:
            return
        name = Path(source).name
        if self._taken(name) and not messagebox.askyesno(
                "Replace file", f"Replace {clean(name)} on the server?", parent=self):
            return
        self._change(lambda directory: self.view.client.sftp_upload(self.profile, Path(source), directory))

    def mkdir(self) -> None:
        name = self._ask_name("New folder") if self.directory else None
        if name:
            self._change(lambda directory: self.view.client.sftp_mkdir(self.profile, directory, name))

    def rename(self) -> None:
        entry = self.selected()
        name = self._ask_name("Rename", entry.name) if entry else None
        if not name or name == entry.name:
            return
        if self._taken(name):
            self.status.configure(text="An item with that name already exists.")
            return
        self._change(lambda directory: self.view.client.sftp_rename(self.profile, directory, entry.name, name))

    def delete(self) -> None:
        entry = self.selected()
        if not entry:
            return
        what = "empty folder" if entry.kind == "dir" else entry.kind
        if not self.view.confirm("Delete", f"Permanently delete this {what} on {self.profile.name}?\n\n"
                                 f"{clean(posixpath.join(self.directory, entry.name))}\n\n"
                                 "This cannot be undone.", "Delete"):
            return
        self._change(lambda directory: self.view.client.sftp_delete(
            self.profile, directory, entry.name, entry.kind == "dir"))


__all__ = ["RemoteServersView", "SftpWindow", "RemoteError"]
