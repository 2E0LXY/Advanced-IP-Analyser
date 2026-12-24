"""Wireshark 5.0 style packet viewer: themed packet list, details tree, hex pane and I/O graph."""

from __future__ import annotations

import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import colorchooser, filedialog, messagebox, simpledialog, ttk
from tkinter import font as tkfont

from . import packet_stats as stats
from .capture_compress import save_capture_copy
from .packet_detail import Layer, ascii_column, hex_column, hex_dump, packet_layers
from .packet_filters import (QUICK_FILTERS, FilterSyntaxError, compile_filter, load_saved_filters,
                             save_saved_filters)
from .packet_process import ProcessInfo, ProcessMap, snapshot_processes
from .packet_themes import (APPEARANCES, BUILTIN_THEMES, ROW_KEYS, Theme, ViewerPrefs,
                            _COLOUR_FIELDS, load_personal_themes, load_prefs, protocol_key, resolve_theme,
                            row_colours, save_personal_theme, save_prefs)
from .packet_tools import PacketRecord

PLACEHOLDER = "Apply a display filter \u2026 <Ctrl-/>"
COLUMNS = (
    ("no", "No.", 64, "e"), ("time", "Time", 112, "w"), ("delta", "Delta", 86, "e"),
    ("source", "Source", 170, "w"), ("sport", "Src port", 70, "e"), ("destination", "Destination", 170, "w"),
    ("dport", "Dst port", 70, "e"), ("protocol", "Protocol", 86, "w"), ("length", "Length", 70, "e"),
    ("pid", "PID", 64, "e"), ("proc", "Proc Name", 120, "w"), ("tag", "Tag", 110, "w"),
    ("info", "Info", 380, "w"),
)
DEFAULT_COLUMNS = ("no", "time", "source", "destination", "protocol", "length", "pid", "proc", "info")
INTERVALS = (("Auto", 0.0), ("0.1 s", 0.1), ("1 s", 1.0), ("5 s", 5.0), ("10 s", 10.0), ("60 s", 60.0))
MENUS = ("File", "Edit", "View", "Go", "Capture", "Analyze", "Statistics", "Tools", "Help")


class PacketViewer(ttk.Frame):
    """Packet analysis workspace embedded in the main application."""

    def __init__(self, parent: tk.Misc, capture: Path, records: list[PacketRecord],
                 on_open_capture=None, local_capture: bool = False, prefs_path: Path | None = None,
                 theme_dir: Path | None = None):
        super().__init__(parent, style="PV.TFrame")
        self.capture = capture
        self.records = records
        self.on_open_capture = on_open_capture
        self.local_capture = local_capture
        self.prefs_path = prefs_path
        self.theme_dir = theme_dir
        self.prefs = load_prefs(prefs_path)
        self.personal = load_personal_themes(theme_dir)
        self.theme: Theme = resolve_theme(self.prefs.theme, self.prefs.appearance, self.prefs.contrast,
                                          self.personal)
        self.zoom = self.prefs.zoom
        self.colorize = self.prefs.colorize
        self.visible_columns = tuple(c for c in self.prefs.columns if c in {col[0] for col in COLUMNS}) \
            or DEFAULT_COLUMNS
        self.deltas = stats.delta_times(records)
        self.tags = stats.PacketTags()
        self.processes: dict[int, ProcessInfo] = {}
        self.resolve_processes = tk.BooleanVar(value=False)
        self.io_by = tk.StringVar(value="packets")
        self.io_average = tk.StringVar(value="sma")
        self.io_interval = tk.StringVar(value="Auto")
        self.show_graph = tk.BooleanVar(value=True)
        self.theme_var = tk.StringVar(value=self.theme.name)
        self.appearance_var = tk.StringVar(value=self.prefs.appearance)
        self.contrast_var = tk.IntVar(value=self.prefs.contrast)
        self.colorize_var = tk.BooleanVar(value=self.colorize)
        self.column_vars = {key: tk.BooleanVar(value=key in self.visible_columns) for key, *_ in COLUMNS}
        self.filter_predicate = compile_filter("")
        self.filter_expression = ""
        self.saved_filters: dict[str, str] = {}
        try:
            self.saved_filters = load_saved_filters()
        except (OSError, ValueError):
            pass
        self.items: dict[str, PacketRecord] = {}
        self.number_item: dict[int, str] = {}
        self.shown: list[PacketRecord] = []
        self.detail_ranges: dict[str, tuple[int, int]] = {}
        self._menus: list[tk.Menu] = []
        self._menu_buttons: list[tk.Menubutton] = []
        self._plain: list[tk.Widget] = []
        self._placeholder_active = False
        self._find_text = ""
        self._display: dict[int, tuple[str, str]] = {}

        self.ui_font = tkfont.nametofont("TkDefaultFont").copy()
        self.mono_font = tkfont.nametofont("TkFixedFont").copy()
        self.bold_font = self.ui_font.copy()
        self._base_size = abs(int(self.ui_font.cget("size"))) or 10
        self.style = ttk.Style(self)

        self._build_menus()
        self._build_toolbar()
        self._build_filter_bar()
        self._build_panes()
        self._build_status()
        self._bind_shortcuts()
        self.apply_theme()
        self._show_placeholder()
        if local_capture:
            self._toggle_processes(auto=True)
        self.refresh()

    # ---- construction -------------------------------------------------------------

    def _menu(self, parent: tk.Misc) -> tk.Menu:
        menu = tk.Menu(parent, tearoff=False)
        self._menus.append(menu)
        return menu

    def _build_menus(self) -> None:
        bar = tk.Frame(self, bd=0)
        bar.pack(fill="x")
        self._plain.append(bar)
        self.menubar = bar
        title = tk.Label(bar, text="Packet viewer", padx=10)
        title.pack(side="left")
        self._plain.append(title)
        self.menu_title = title
        self.menus: dict[str, tk.Menu] = {}
        for name in MENUS:
            button = tk.Menubutton(bar, text=name, padx=8, pady=4, bd=0, relief="flat", underline=0)
            menu = self._menu(button)
            button.configure(menu=menu)
            button.pack(side="left")
            self._menu_buttons.append(button)
            self.menus[name] = menu
        m = self.menus
        if self.on_open_capture is not None:
            m["File"].add_command(label="Open another capture\u2026", command=self.on_open_capture,
                                  accelerator="Ctrl+O")
        m["File"].add_command(label="Save capture as\u2026", command=self.save_capture, accelerator="Ctrl+S")
        m["File"].add_command(label="Export packet list as CSV\u2026", command=self.export_csv)
        m["Edit"].add_command(label="Find packet\u2026", command=self.find_packet, accelerator="Ctrl+F")
        m["Edit"].add_command(label="Find next", command=self.find_next, accelerator="F3")
        m["Edit"].add_separator()
        m["Edit"].add_command(label="Tag packet\u2026", command=self.tag_selected, accelerator="Ctrl+T")
        m["Edit"].add_command(label="Clear tag", command=self.clear_tag)
        m["Edit"].add_command(label="Open tag link\u2026", command=self.open_tag_link)
        m["Edit"].add_separator()
        m["Edit"].add_command(label="Copy summary", command=self.copy_summary, accelerator="Ctrl+C")
        m["Edit"].add_command(label="Clear display filter", command=lambda: self.set_filter(""))
        self._build_view_menu(m["View"])
        for label, command, accel in (
                ("Go to packet\u2026", self.goto_packet, "Ctrl+G"), ("First packet", lambda: self._jump(0), "Ctrl+Home"),
                ("Last packet", lambda: self._jump(-1), "Ctrl+End"),
                ("Previous packet", lambda: self._step(-1), "Ctrl+Up"), ("Next packet", lambda: self._step(1), "Ctrl+Down")):
            m["Go"].add_command(label=label, command=command, accelerator=accel)
        if self.on_open_capture is not None:
            m["Capture"].add_command(label="Open another capture\u2026", command=self.on_open_capture)
        m["Capture"].add_checkbutton(label="Resolve process (PID, name) from live sockets",
                                     variable=self.resolve_processes, command=self._toggle_processes)
        for name, expression in QUICK_FILTERS:
            m["Analyze"].add_command(label=name, command=lambda value=expression: self.set_filter(value))
        m["Analyze"].add_separator()
        m["Analyze"].add_command(label="Conversation filter for selected packet", command=self.conversation_filter)
        m["Statistics"].add_command(label="Distribution\u2026", command=self.distribution_dialog)
        io = self._menu(m["Statistics"])
        m["Statistics"].add_cascade(label="I/O Graph", menu=io)
        for label, value in (("Packets/s", "packets"), ("Bytes/s", "bytes")):
            io.add_radiobutton(label=label, value=value, variable=self.io_by, command=self.draw_graph)
        io.add_separator()
        for label, value in (("No average", "none"), ("Simple moving average (SMA)", "sma"),
                             ("Exponentially weighted moving average (EWMA)", "ewma")):
            io.add_radiobutton(label=label, value=value, variable=self.io_average, command=self.draw_graph)
        io.add_separator()
        for label, _value in INTERVALS:
            io.add_radiobutton(label=f"Interval: {label}", value=label, variable=self.io_interval,
                               command=self.draw_graph)
        m["Tools"].add_command(label="Theme designer\u2026", command=self.theme_designer)
        m["Tools"].add_command(label="Export packet list as CSV\u2026", command=self.export_csv)
        m["Help"].add_command(label="Keyboard shortcuts", command=self.show_shortcuts)
        m["Help"].add_command(label="What this viewer does not do", command=self.show_limits)

    def _build_view_menu(self, view: tk.Menu) -> None:
        self.theme_menu = self._menu(view)
        view.add_cascade(label="Theme", menu=self.theme_menu)
        appearance = self._menu(view)
        view.add_cascade(label="Appearance", menu=appearance)
        for label in APPEARANCES:
            appearance.add_radiobutton(label=label.title(), value=label, variable=self.appearance_var,
                                       command=self._change_appearance)
        contrast = self._menu(view)
        view.add_cascade(label="Contrast", menu=contrast)
        for label, value in (("Normal", 0), ("Higher", 1), ("Highest", 2)):
            contrast.add_radiobutton(label=label, value=value, variable=self.contrast_var,
                                     command=self._change_contrast)
        view.add_checkbutton(label="Colorize packet list", variable=self.colorize_var, command=self._toggle_colorize)
        view.add_separator()
        view.add_command(label="Zoom in", command=lambda: self.set_zoom(self.zoom + 10), accelerator="Ctrl++")
        view.add_command(label="Zoom out", command=lambda: self.set_zoom(self.zoom - 10), accelerator="Ctrl+-")
        view.add_command(label="Reset zoom", command=lambda: self.set_zoom(100), accelerator="Ctrl+0")
        view.add_separator()
        columns = self._menu(view)
        view.add_cascade(label="Displayed columns", menu=columns)
        for key, label, *_ in COLUMNS:
            columns.add_checkbutton(label=label, variable=self.column_vars[key], command=self._change_columns)
        view.add_checkbutton(label="I/O graph", variable=self.show_graph, command=self._toggle_graph)
        self._rebuild_theme_menu()

    def _rebuild_theme_menu(self) -> None:
        self.theme_menu.delete(0, "end")
        for name in list(BUILTIN_THEMES) + sorted(self.personal):
            self.theme_menu.add_radiobutton(label=name, value=name, variable=self.theme_var,
                                            command=self._change_theme)

    def _build_toolbar(self) -> None:
        bar = ttk.Frame(self, style="PV.TFrame", padding=(6, 4))
        bar.pack(fill="x")
        self.toolbar = bar
        specs = [("Open", self.on_open_capture), ("Save", self.save_capture), ("Find", self.find_packet),
                 ("Go to", self.goto_packet), ("First", lambda: self._jump(0)), ("Last", lambda: self._jump(-1)),
                 ("Zoom +", lambda: self.set_zoom(self.zoom + 10)), ("Zoom \u2212", lambda: self.set_zoom(self.zoom - 10)),
                 ("100%", lambda: self.set_zoom(100)), ("Distribution", self.distribution_dialog),
                 ("Theme", self.theme_designer)]
        for text, command in specs:
            if command is None:
                continue
            ttk.Button(bar, text=text, command=command, style="PV.Tool.TButton").pack(side="left", padx=2)
        self.capture_label = ttk.Label(bar, style="PV.TLabel", text=f"Capture: {self.capture.name}")
        self.capture_label.pack(side="right", padx=6)

    def _build_filter_bar(self) -> None:
        bar = ttk.Frame(self, style="PV.TFrame", padding=(6, 2, 6, 4))
        bar.pack(fill="x")
        self.filter_text = tk.StringVar()
        self.filter_entry = tk.Entry(bar, textvariable=self.filter_text, relief="flat", bd=0,
                                     highlightthickness=1, insertwidth=2)
        self.filter_entry.pack(side="left", fill="x", expand=True, ipady=5, padx=(0, 6))
        self.filter_entry.bind("<Return>", lambda _e: self.apply_filter())
        self.filter_entry.bind("<KeyRelease>", self._on_filter_key)
        self.filter_entry.bind("<FocusIn>", self._clear_placeholder)
        self.filter_entry.bind("<FocusOut>", self._show_placeholder)
        ttk.Button(bar, text="Apply", command=self.apply_filter, style="PV.Tool.TButton").pack(side="left", padx=2)
        ttk.Button(bar, text="Clear", command=lambda: self.set_filter(""), style="PV.Tool.TButton").pack(side="left", padx=2)
        self.filter_button = tk.Menubutton(bar, text="Filters \u25be", relief="flat", bd=0, padx=8, pady=4)
        self.filter_menu = self._menu(self.filter_button)
        self.filter_button.configure(menu=self.filter_menu)
        self.filter_button.pack(side="left", padx=2)
        self._menu_buttons.append(self.filter_button)
        ttk.Button(bar, text="Save filter\u2026", command=self.save_filter, style="PV.Tool.TButton").pack(side="left", padx=2)
        self.filter_status = ttk.Label(bar, style="PV.TLabel", text="")
        self.rebuild_filter_menu()

    def _build_panes(self) -> None:
        outer = ttk.Panedwindow(self, orient="vertical", style="PV.TPanedwindow")
        outer.pack(fill="both", expand=True)
        self.outer = outer
        list_frame = ttk.Frame(outer, style="PV.TFrame")
        outer.add(list_frame, weight=3)
        keys = [c[0] for c in COLUMNS]
        self.table = ttk.Treeview(list_frame, columns=keys, show="headings", selectmode="browse",
                                  style="PV.Treeview")
        for key, label, width, anchor in COLUMNS:
            self.table.heading(key, text=label, command=lambda k=key: self.sort_by(k))
            self.table.column(key, width=width, anchor=anchor, stretch=key in {"source", "destination", "info"})
        self.table.configure(displaycolumns=[k for k in keys if k in self.visible_columns])
        ysb = ttk.Scrollbar(list_frame, orient="vertical", command=self.table.yview, style="PV.Vertical.TScrollbar")
        xsb = ttk.Scrollbar(list_frame, orient="horizontal", command=self.table.xview, style="PV.Horizontal.TScrollbar")
        self.table.configure(yscrollcommand=ysb.set, xscrollcommand=xsb.set)
        ysb.pack(side="right", fill="y")
        xsb.pack(side="bottom", fill="x")
        self.table.pack(side="left", fill="both", expand=True)
        self.table.bind("<<TreeviewSelect>>", self.show_detail)
        self.table.bind("<Button-3>", self._context_menu)
        self.table.bind("<Double-1>", self._double_click)
        self._sort: tuple[str, bool] | None = None

        lower = ttk.Panedwindow(outer, orient="horizontal", style="PV.TPanedwindow")
        outer.add(lower, weight=2)
        self.lower = lower
        detail_frame = ttk.Frame(lower, style="PV.TFrame")
        lower.add(detail_frame, weight=3)
        self.details = ttk.Treeview(detail_frame, show="tree", selectmode="browse", style="PV.Details.Treeview")
        dsb = ttk.Scrollbar(detail_frame, orient="vertical", command=self.details.yview, style="PV.Vertical.TScrollbar")
        self.details.configure(yscrollcommand=dsb.set)
        dsb.pack(side="right", fill="y")
        self.details.pack(side="left", fill="both", expand=True)
        self.details.bind("<<TreeviewSelect>>", self._on_detail_select)

        right = ttk.Panedwindow(lower, orient="vertical", style="PV.TPanedwindow")
        lower.add(right, weight=3)
        self.right = right
        hex_frame = ttk.Frame(right, style="PV.TFrame")
        right.add(hex_frame, weight=3)
        self.hex = tk.Text(hex_frame, wrap="none", height=8, width=76, bd=0, highlightthickness=0,
                           state="disabled", cursor="arrow", padx=8, pady=6)
        self.hex.tag_configure("range")
        self.hex.tag_configure("range_ascii")
        self.hex.pack(fill="both", expand=True)
        self._plain.append(self.hex)
        graph_frame = ttk.Frame(right, style="PV.TFrame")
        right.add(graph_frame, weight=2)
        self.graph_frame = graph_frame
        self.graph_title = ttk.Label(graph_frame, style="PV.Heading.TLabel", padding=(8, 4))
        self.graph_title.pack(fill="x")
        self.graph = tk.Canvas(graph_frame, height=90, bd=0, highlightthickness=0)
        self.graph.pack(fill="both", expand=True)
        self.graph.bind("<Configure>", lambda _e: self.draw_graph())
        self._plain.append(self.graph)

    def _build_status(self) -> None:
        self.status = ttk.Label(self, style="PV.Status.TLabel", anchor="w", padding=(8, 3))
        self.status.pack(fill="x", side="bottom")

    def _bind_shortcuts(self) -> None:
        bindings = {
            "<Control-slash>": lambda: self.filter_entry.focus_set(), "<Control-f>": self.find_packet,
            "<F3>": self.find_next, "<Control-g>": self.goto_packet, "<Control-t>": self.tag_selected,
            "<Control-s>": self.save_capture, "<Control-Home>": lambda: self._jump(0),
            "<Control-End>": lambda: self._jump(-1), "<Control-Up>": lambda: self._step(-1),
            "<Control-Down>": lambda: self._step(1), "<Control-plus>": lambda: self.set_zoom(self.zoom + 10),
            "<Control-equal>": lambda: self.set_zoom(self.zoom + 10), "<Control-minus>": lambda: self.set_zoom(self.zoom - 10),
            "<Control-0>": lambda: self.set_zoom(100),
        }
        if self.on_open_capture is not None:
            bindings["<Control-o>"] = self.on_open_capture
        for sequence, command in bindings.items():
            self.bind(sequence, lambda _e, c=command: (c(), "break")[1])
        for widget in (self.table, self.details, self.filter_entry, self.hex):
            widget.bindtags(widget.bindtags() + (str(self),))

    # ---- theme, zoom, preferences -------------------------------------------------

    def _save_prefs(self) -> None:
        try:
            save_prefs(ViewerPrefs(self.theme_var.get(), self.appearance_var.get(), self.contrast_var.get(),
                                   self.zoom, self.colorize, self.visible_columns), self.prefs_path)
        except OSError:
            pass

    def _change_theme(self) -> None:
        self.apply_theme()
        self._save_prefs()

    def _change_appearance(self) -> None:
        self.apply_theme()
        self._save_prefs()

    def _change_contrast(self) -> None:
        self.apply_theme()
        self._save_prefs()

    def _toggle_colorize(self) -> None:
        self.colorize = self.colorize_var.get()
        self._configure_row_tags()
        self._save_prefs()

    def _system_dark(self) -> bool:
        return True

    def apply_theme(self, override: Theme | None = None) -> None:
        theme = override or resolve_theme(self.theme_var.get(), self.appearance_var.get(),
                                          self.contrast_var.get(), self.personal, self._system_dark())
        self.theme = theme
        s, t = self.style, theme
        scale = self.zoom / 100
        size = max(7, round(self._base_size * scale))
        self.ui_font.configure(size=size)
        self.bold_font.configure(size=size, weight="bold")
        self.mono_font.configure(size=size)
        rowheight = int(self.ui_font.metrics("linespace") + 8)
        s.configure("PV.TFrame", background=t.window)
        s.configure("PV.TLabel", background=t.window, foreground=t.muted, font=self.ui_font)
        s.configure("PV.Heading.TLabel", background=t.heading, foreground=t.text, font=self.bold_font)
        s.configure("PV.Status.TLabel", background=t.heading, foreground=t.muted, font=self.ui_font)
        s.configure("PV.Tool.TButton", background=t.heading, foreground=t.text, bordercolor=t.border,
                    lightcolor=t.heading, darkcolor=t.heading, padding=(8, 3), font=self.ui_font, relief="flat")
        s.configure("PV.Tool.TButton", width=0)
        s.map("PV.Tool.TButton", background=[("active", t.accent)], foreground=[("active", t.selection_text)])
        for name, rows in (("PV.Treeview", rowheight), ("PV.Details.Treeview", rowheight)):
            s.configure(name, background=t.panel, fieldbackground=t.panel, foreground=t.text,
                        bordercolor=t.border, lightcolor=t.border, darkcolor=t.border,
                        rowheight=rows, font=self.ui_font, borderwidth=0)
            s.map(name, background=[("selected", t.selection)], foreground=[("selected", t.selection_text)])
        s.configure("PV.Treeview.Heading", background=t.heading, foreground=t.text, relief="flat",
                    font=self.bold_font, bordercolor=t.border, lightcolor=t.heading, darkcolor=t.heading)
        s.map("PV.Treeview.Heading", background=[("active", t.border)])
        for orient in ("Vertical", "Horizontal"):
            s.configure(f"PV.{orient}.TScrollbar", background=t.heading, troughcolor=t.window, bordercolor=t.window,
                        arrowcolor=t.muted, lightcolor=t.heading, darkcolor=t.heading, relief="flat")
            s.map(f"PV.{orient}.TScrollbar", background=[("active", t.border)])
        s.configure("PV.TPanedwindow", background=t.border)
        s.configure("Sash", sashthickness=4)
        self.configure(style="PV.TFrame")
        for widget in self._plain:
            kind = widget.winfo_class()
            if widget is self.hex:
                widget.configure(background=t.panel, foreground=t.text, font=self.mono_font,
                                 selectbackground=t.selection, selectforeground=t.selection_text)
            elif kind == "Canvas":
                widget.configure(background=t.panel)
            elif kind == "Label":
                widget.configure(background=t.heading, foreground=t.muted, font=self.bold_font)
            else:
                widget.configure(background=t.heading)
        self.hex.tag_configure("range", background=t.accent, foreground=t.selection_text)
        self.hex.tag_configure("range_ascii", background=t.accent, foreground=t.selection_text)
        for button in self._menu_buttons:
            button.configure(background=t.heading, foreground=t.text, activebackground=t.accent,
                             activeforeground=t.selection_text, font=self.ui_font)
        for menu in self._menus:
            menu.configure(background=t.panel, foreground=t.text, activebackground=t.accent,
                           activeforeground=t.selection_text, font=self.ui_font, bd=0)
        self.filter_entry.configure(font=self.mono_font, insertbackground=t.text, highlightbackground=t.border,
                                    highlightcolor=t.accent)
        for key, _label, width, _anchor in COLUMNS:
            self.table.column(key, width=int(width * scale))
        self._configure_row_tags()
        self._style_filter_entry()
        self.draw_graph()
        self._update_status()

    def _configure_row_tags(self) -> None:
        for key in ROW_KEYS:
            if self.colorize:
                background, foreground = row_colours(self.theme, key)
            else:
                background, foreground = self.theme.panel, self.theme.text
            self.table.tag_configure(f"row_{key}", background=background, foreground=foreground)

    def set_zoom(self, percent: int) -> None:
        self.zoom = max(50, min(300, int(percent)))
        self.apply_theme()
        self._save_prefs()

    # ---- filter bar ---------------------------------------------------------------

    def _style_filter_entry(self) -> None:
        if self._placeholder_active:
            self.filter_entry.configure(background=self.theme.entry, foreground=self.theme.muted)
            return
        text = self.filter_text.get().strip()
        try:
            compile_filter(text)
            background = self.theme.entry_ok if text else self.theme.entry
        except FilterSyntaxError:
            background = self.theme.entry_bad
        self.filter_entry.configure(background=background, foreground=self.theme.text)

    def _show_placeholder(self, _event=None) -> None:
        if not self.filter_text.get():
            self._placeholder_active = True
            self.filter_text.set(PLACEHOLDER)
            self._style_filter_entry()

    def _clear_placeholder(self, _event=None) -> None:
        if self._placeholder_active:
            self._placeholder_active = False
            self.filter_text.set("")
            self._style_filter_entry()

    def _filter_value(self) -> str:
        return "" if self._placeholder_active else self.filter_text.get().strip()

    def _on_filter_key(self, _event=None) -> None:
        self._style_filter_entry()

    def apply_filter(self) -> bool:
        expression = self._filter_value()
        try:
            predicate = compile_filter(expression)
        except FilterSyntaxError as error:
            self._style_filter_entry()
            self.status.configure(text=f"Filter error: {error}")
            return False
        self.filter_predicate = predicate
        self.filter_expression = expression
        self._style_filter_entry()
        self.refresh()
        return True

    def set_filter(self, expression: str) -> None:
        self._placeholder_active = False
        self.filter_text.set(expression)
        if not expression:
            self._show_placeholder()
        self.apply_filter()

    def rebuild_filter_menu(self) -> None:
        self.filter_menu.delete(0, "end")
        for name, expression in QUICK_FILTERS:
            self.filter_menu.add_command(label=name, command=lambda value=expression: self.set_filter(value))
        if self.saved_filters:
            self.filter_menu.add_separator()
            for name, expression in sorted(self.saved_filters.items(), key=lambda item: item[0].casefold()):
                submenu = self._menu(self.filter_menu)
                submenu.add_command(label="Use", command=lambda value=expression: self.set_filter(value))
                submenu.add_command(label="Delete", command=lambda value=name: self.delete_filter(value))
                self.filter_menu.add_cascade(label=f"Saved \u00b7 {name}", menu=submenu)
        self.apply_theme_menus()

    def apply_theme_menus(self) -> None:
        t = self.theme
        for menu in self._menus:
            menu.configure(background=t.panel, foreground=t.text, activebackground=t.accent,
                           activeforeground=t.selection_text, font=self.ui_font, bd=0)

    def save_filter(self) -> None:
        expression = self._filter_value()
        try:
            compile_filter(expression)
        except FilterSyntaxError as error:
            messagebox.showerror("Invalid filter", str(error), parent=self)
            return
        if not expression:
            messagebox.showinfo("Nothing to save", "Enter a display filter first.", parent=self)
            return
        name = simpledialog.askstring("Save display filter", "Filter name:", parent=self)
        if not name:
            return
        updated = dict(self.saved_filters)
        updated[name.strip()] = expression
        try:
            save_saved_filters(updated)
        except (OSError, ValueError) as error:
            messagebox.showerror("Could not save filter", str(error), parent=self)
            return
        self.saved_filters = updated
        self.rebuild_filter_menu()

    def delete_filter(self, name: str) -> None:
        if not messagebox.askyesno("Delete display filter", f"Delete {name!r}?", parent=self):
            return
        updated = dict(self.saved_filters)
        updated.pop(name, None)
        try:
            save_saved_filters(updated)
        except (OSError, ValueError) as error:
            messagebox.showerror("Could not delete filter", str(error), parent=self)
            return
        self.saved_filters = updated
        self.rebuild_filter_menu()

    # ---- packet list --------------------------------------------------------------

    def display_for(self, record: PacketRecord) -> tuple[str, str]:
        cached = self._display.get(record.number)
        if cached is None:
            cached = self._display[record.number] = stats.display_protocol_info(record)
        return cached

    def _row_values(self, record: PacketRecord) -> tuple:
        info = self.processes.get(record.number)
        protocol, summary = self.display_for(record)
        values = {
            "no": record.number, "time": record.time_text, "delta": stats.delta_text(self.deltas.get(record.number, 0.0)),
            "source": record.source, "sport": record.source_port or "", "destination": record.destination,
            "dport": record.destination_port or "", "protocol": protocol, "length": record.length,
            "pid": info.pid if info else "", "proc": info.name if info else "",
            "tag": self.tags.get(record.number), "info": summary,
        }
        return tuple(values[c[0]] for c in COLUMNS)

    def refresh(self) -> None:
        selected = self.selected_record()
        self.table.delete(*self.table.get_children())
        self.items.clear()
        self.number_item.clear()
        self.shown = []
        for record in self.records:
            if not self.filter_predicate(record):
                continue
            item = self.table.insert("", "end", values=self._row_values(record),
                                     tags=(f"row_{protocol_key(self.display_for(record)[0])}",))
            self.items[item] = record
            self.number_item[record.number] = item
            self.shown.append(record)
        if selected is not None and selected.number in self.number_item:
            self._select_item(self.number_item[selected.number])
        else:
            self._clear_detail()
        self.draw_graph()
        self._update_status()

    def _update_status(self) -> None:
        record = self.selected_record()
        parts = [f"Packets: {len(self.records):,}", f"Displayed: {len(self.shown):,}"]
        if record is not None:
            parts.append(f"Selected: {record.number}")
        if self.filter_expression:
            parts.append(f"Filter: {self.filter_expression}")
        parts.append(f"Theme: {self.theme.name}")
        if self.processes:
            parts.append(f"Processes: {len(self.processes):,} matched")
        self.status.configure(text="   \u00b7   ".join(parts))

    def selected_record(self) -> PacketRecord | None:
        selected = self.table.selection()
        return self.items.get(selected[0]) if selected else None

    def _select_item(self, item: str) -> None:
        self.table.selection_set(item)
        self.table.focus(item)
        self.table.see(item)

    def sort_by(self, key: str) -> None:
        descending = self._sort == (key, False)
        self._sort = (key, descending)
        extract = {
            "no": lambda r: r.number, "time": lambda r: r.timestamp, "delta": lambda r: self.deltas.get(r.number, 0.0),
            "source": lambda r: r.source, "sport": lambda r: r.source_port or 0, "destination": lambda r: r.destination,
            "dport": lambda r: r.destination_port or 0, "protocol": lambda r: self.display_for(r)[0], "length": lambda r: r.length,
            "pid": lambda r: self.processes[r.number].pid if r.number in self.processes else -1,
            "proc": lambda r: self.processes[r.number].name.casefold() if r.number in self.processes else "",
            "tag": lambda r: self.tags.get(r.number).casefold(), "info": lambda r: self.display_for(r)[1].casefold(),
        }[key]
        self.records = sorted(self.records, key=extract, reverse=descending)
        self.refresh()

    def _change_columns(self) -> None:
        keys = [c[0] for c in COLUMNS]
        chosen = [k for k in keys if self.column_vars[k].get()] or list(DEFAULT_COLUMNS)
        self.visible_columns = tuple(chosen)
        self.table.configure(displaycolumns=chosen)
        self._save_prefs()

    # ---- details and hex ----------------------------------------------------------

    def _clear_detail(self) -> None:
        self.details.delete(*self.details.get_children())
        self.detail_ranges.clear()
        self._set_hex("")

    def _set_hex(self, text: str) -> None:
        self.hex.configure(state="normal")
        self.hex.delete("1.0", "end")
        self.hex.insert("1.0", text)
        self.hex.configure(state="disabled")

    def _insert_layer(self, parent: str, layer: Layer, open_top: bool) -> None:
        item = self.details.insert(parent, "end", text=layer.title, open=open_top)
        if layer.byte_range is not None:
            self.detail_ranges[item] = layer.byte_range
        for child in layer.children:
            self._insert_layer(item, child, False)

    def show_detail(self, _event=None) -> None:
        record = self.selected_record()
        self._clear_detail()
        if record is None:
            self._update_status()
            return
        for layer in packet_layers(record):
            self._insert_layer("", layer, layer.title.startswith("Frame") is False)
        self._set_hex(hex_dump(record.preview))
        self._update_status()

    def _on_detail_select(self, _event=None) -> None:
        selected = self.details.selection()
        self.hex.tag_remove("range", "1.0", "end")
        self.hex.tag_remove("range_ascii", "1.0", "end")
        if not selected or selected[0] not in self.detail_ranges:
            return
        start, end = self.detail_ranges[selected[0]]
        for index in range(start, end):
            line = index // 16 + 1
            col = hex_column(index)
            self.hex.tag_add("range", f"{line}.{col}", f"{line}.{col + 2}")
            self.hex.tag_add("range_ascii", f"{line}.{ascii_column(index)}", f"{line}.{ascii_column(index) + 1}")

    # ---- navigation and search ----------------------------------------------------

    def _jump(self, index: int) -> None:
        if not self.shown:
            return
        record = self.shown[index]
        self._select_item(self.number_item[record.number])

    def _step(self, delta: int) -> None:
        if not self.shown:
            return
        current = self.selected_record()
        position = self.shown.index(current) if current in self.shown else (-1 if delta > 0 else len(self.shown))
        position = max(0, min(len(self.shown) - 1, position + delta))
        self._select_item(self.number_item[self.shown[position].number])

    def goto_packet(self) -> None:
        value = simpledialog.askinteger("Go to packet", "Packet number:", parent=self, minvalue=1)
        if value is None:
            return
        item = self.number_item.get(value)
        if item is None:
            messagebox.showinfo("Go to packet", f"Packet {value} is not in the displayed list.", parent=self)
            return
        self._select_item(item)

    def find_packet(self) -> None:
        text = simpledialog.askstring("Find packet", "Find text in source, destination, protocol, info or tag:",
                                      parent=self, initialvalue=self._find_text)
        if text:
            self._find_text = text.strip()
            self.find_next(from_start=True)

    def find_next(self, from_start: bool = False) -> None:
        if not self._find_text or not self.shown:
            return
        needle = self._find_text.casefold()
        current = self.selected_record()
        start = 0
        if not from_start and current in self.shown:
            start = self.shown.index(current) + 1
        order = self.shown[start:] + self.shown[:start]
        for record in order:
            haystack = " ".join((record.source, record.destination, *self.display_for(record),
                                 self.tags.get(record.number))).casefold()
            if needle in haystack:
                self._select_item(self.number_item[record.number])
                return
        messagebox.showinfo("Find packet", f"{self._find_text!r} was not found.", parent=self)

    # ---- tags, copy, context menu -------------------------------------------------

    def tag_selected(self) -> None:
        record = self.selected_record()
        if record is None:
            return
        text = simpledialog.askstring("Tag packet", "Tag (text, emoji or a web link):", parent=self,
                                      initialvalue=self.tags.get(record.number))
        if text is None:
            return
        try:
            self.tags.set(record.number, text)
        except ValueError as error:
            messagebox.showerror("Tag packet", str(error), parent=self)
            return
        self._refresh_row(record)

    def clear_tag(self) -> None:
        record = self.selected_record()
        if record is not None:
            self.tags.clear(record.number)
            self._refresh_row(record)

    def open_tag_link(self) -> None:
        record = self.selected_record()
        tag = self.tags.get(record.number) if record else ""
        if not stats.is_url_tag(tag):
            messagebox.showinfo("Open tag link", "The selected packet has no web link tag.", parent=self)
            return
        if messagebox.askyesno("Open tag link", f"Open this link in your web browser?\n\n{tag}", parent=self):
            webbrowser.open(tag)

    def _refresh_row(self, record: PacketRecord) -> None:
        item = self.number_item.get(record.number)
        if item:
            self.table.item(item, values=self._row_values(record))

    def summary_text(self, record: PacketRecord) -> str:
        return (f"{record.number}\t{record.time_text}\t{record.source}\t{record.destination}\t"
                f"{record.protocol}\t{record.length}\t{record.info}")

    def copy_summary(self) -> None:
        record = self.selected_record()
        if record is not None:
            self.clipboard_clear()
            self.clipboard_append(self.summary_text(record))

    def conversation_filter(self) -> None:
        record = self.selected_record()
        if record is None or not record.source or "." not in record.source + record.destination and ":" not in record.source:
            return
        try:
            expression = f"ip.addr == {record.source} && ip.addr == {record.destination}"
            compile_filter(expression)
        except FilterSyntaxError:
            messagebox.showinfo("Conversation filter", "The selected packet has no IP conversation.", parent=self)
            return
        self.set_filter(expression)

    def _context_menu(self, event) -> None:
        item = self.table.identify_row(event.y)
        if item:
            self.table.selection_set(item)
        record = self.selected_record()
        if record is None:
            return
        menu = self._menu(self)
        menu.configure(background=self.theme.panel, foreground=self.theme.text, activebackground=self.theme.accent,
                       activeforeground=self.theme.selection_text, font=self.ui_font)
        candidates = [
            ("Apply as filter: protocol", f'protocol == "{record.protocol.casefold()}"'),
        ]
        for label, address, field in (("source", record.source, "ip.src"), ("destination", record.destination, "ip.dst")):
            try:
                import ipaddress
                ipaddress.ip_address(address)
                candidates.append((f"Apply as filter: {label} {address}", f"{field} == {address}"))
            except ValueError:
                pass
        for label, port, side in (("source port", record.source_port, "srcport"),
                                  ("destination port", record.destination_port, "dstport")):
            if port:
                candidates.append((f"Apply as filter: {label} {port}", f"(tcp.{side} == {port} || udp.{side} == {port})"))
        for label, expression in candidates:
            menu.add_command(label=label, command=lambda e=expression: self.set_filter(e))
        menu.add_command(label="Conversation filter", command=self.conversation_filter)
        menu.add_separator()
        menu.add_command(label="Tag packet\u2026", command=self.tag_selected)
        menu.add_command(label="Clear tag", command=self.clear_tag)
        menu.add_command(label="Copy summary", command=self.copy_summary)
        menu.tk_popup(event.x_root, event.y_root)

    def _double_click(self, event) -> None:
        if self.table.identify_region(event.x, event.y) == "cell" and self.table.identify_column(event.x):
            record = self.selected_record()
            if record is not None and stats.is_url_tag(self.tags.get(record.number)):
                self.open_tag_link()

    # ---- processes ----------------------------------------------------------------

    def _toggle_processes(self, auto: bool = False) -> None:
        if auto:
            self.resolve_processes.set(True)
        if not self.resolve_processes.get():
            self.processes = {}
            self._set_process_columns(False)
            self.refresh()
            return
        try:
            self.processes = ProcessMap(snapshot_processes().sockets).attribute(self.records)
        except OSError as error:
            self.resolve_processes.set(False)
            self.processes = {}
            if not auto:
                messagebox.showerror("Process resolution", str(error), parent=self)
            return
        self._set_process_columns(True)
        self.refresh()

    def _set_process_columns(self, show: bool) -> None:
        for key in ("pid", "proc"):
            self.column_vars[key].set(show or key in self.prefs.columns)
        self._change_columns()

    # ---- statistics ---------------------------------------------------------------

    def _interval(self) -> float:
        label = self.io_interval.get()
        value = dict(INTERVALS).get(label, 0.0)
        if value:
            return value
        if len(self.shown) < 2:
            return 1.0
        span = max(r.timestamp for r in self.shown) - min(r.timestamp for r in self.shown)
        for step in (0.001, 0.01, 0.1, 1.0, 5.0, 10.0, 60.0, 300.0, 3600.0):
            if span / step <= 150:
                return step
        return 3600.0

    def _toggle_graph(self) -> None:
        if self.show_graph.get():
            self.right.add(self.graph_frame, weight=2)
        else:
            self.right.forget(self.graph_frame)

    def draw_graph(self) -> None:
        canvas = self.graph
        canvas.delete("all")
        t = self.theme
        unit = "Packets/s" if self.io_by.get() == "packets" else "Bytes/s"
        mode = {"none": "", "sma": ", SMA", "ewma": ", EWMA"}[self.io_average.get()]
        self.graph_title.configure(text=f"I/O Graph ({unit}{mode})")
        width, height = max(canvas.winfo_width(), 60), max(canvas.winfo_height(), 40)
        try:
            series = stats.io_series(self.shown, self._interval(), self.io_by.get(), self.io_average.get())
        except ValueError:
            series = []
        left, bottom, top, right = 36, height - 14, 6, width - 8
        canvas.create_line(left, top, left, bottom, fill=t.border)
        canvas.create_line(left, bottom, right, bottom, fill=t.border)
        if not series:
            return
        peak = max(max(value for _x, value, _a in series), 1e-9)
        last = max(series[-1][0], 1e-9)

        def point(x: float, y: float) -> tuple[float, float]:
            return left + (right - left) * (x / last if len(series) > 1 else 0.5), bottom - (bottom - top) * (y / peak)

        canvas.create_text(left - 4, top, text=f"{peak:,.0f}" if peak >= 10 else f"{peak:.1f}", fill=t.muted,
                           anchor="e", font=self.ui_font)
        canvas.create_text(left - 4, bottom, text="0", fill=t.muted, anchor="e", font=self.ui_font)
        canvas.create_text(right, bottom + 2, text=f"{last:,.1f} s", fill=t.muted, anchor="ne", font=self.ui_font)
        if len(series) > 1:
            canvas.create_line(*[c for x, y, _a in series for c in point(x, y)], fill=t.graph_line, width=1.5)
            averages = [(x, a) for x, _y, a in series if a is not None]
            if len(averages) > 1:
                canvas.create_line(*[c for x, a in averages for c in point(x, a)], fill=t.graph_average,
                                   width=1.5, dash=(4, 3))
        else:
            x, y = point(series[0][0], series[0][1])
            canvas.create_oval(x - 3, y - 3, x + 3, y + 3, fill=t.graph_line, outline="")

    def _dialog(self, title: str, size: str) -> tk.Toplevel:
        window = tk.Toplevel(self)
        window.title(title)
        window.geometry(size)
        window.configure(background=self.theme.window)
        window.transient(self.winfo_toplevel())
        return window

    def distribution_dialog(self) -> None:
        window = self._dialog("Distribution", "720x480")
        top = ttk.Frame(window, style="PV.TFrame", padding=8)
        top.pack(fill="x")
        names = list(stats.DISTRIBUTION_FIELDS.values())
        keys = list(stats.DISTRIBUTION_FIELDS)
        variables = [tk.StringVar(value=names[0] if i == 0 else "") for i in range(stats.MAX_DISTRIBUTION_FIELDS)]
        for index, variable in enumerate(variables):
            ttk.Label(top, text=f"Field {index + 1}", style="PV.TLabel").grid(row=0, column=index * 2, padx=(0, 4))
            ttk.Combobox(top, values=[""] + names if index else names, textvariable=variable, width=18,
                         state="readonly").grid(row=0, column=index * 2 + 1, padx=(0, 8))
        filter_var = tk.StringVar(value=self.filter_expression)
        ttk.Label(top, text="Filter", style="PV.TLabel").grid(row=1, column=0, pady=(6, 0))
        tk.Entry(top, textvariable=filter_var, background=self.theme.entry, foreground=self.theme.text,
                 insertbackground=self.theme.text, relief="flat").grid(row=1, column=1, columnspan=6, sticky="ew",
                                                                      pady=(6, 0), ipady=3)
        result = ttk.Treeview(window, columns=("values", "count", "percent"), show="headings", style="PV.Treeview")
        for key, label, width in (("values", "Values", 420), ("count", "Packets", 90), ("percent", "Percent", 90)):
            result.heading(key, text=label)
            result.column(key, width=width, anchor="w" if key == "values" else "e")
        result.pack(fill="both", expand=True, padx=8, pady=8)
        message = ttk.Label(window, style="PV.TLabel", padding=(8, 0, 8, 8))
        message.pack(fill="x")
        rows: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {}

        def run() -> None:
            selected = [keys[names.index(v.get())] for v in variables if v.get() in names]
            result.delete(*result.get_children())
            rows.clear()
            try:
                found = stats.distribution(self.records, selected, filter_var.get(), processes=self.processes)
            except (ValueError, FilterSyntaxError) as error:
                message.configure(text=str(error))
                return
            for row in found:
                item = result.insert("", "end", values=(" \u00b7 ".join(v or "\u2014" for v in row.values),
                                                         row.count, f"{row.percent:.1f}%"))
                rows[item] = (tuple(selected), row.values)
            message.configure(text=f"{len(found)} row(s). Double-click a row to filter the packet list.")

        def use(_event=None) -> None:
            selection = result.selection()
            if selection:
                fields, values = rows[selection[0]]
                expression = stats.filter_for_row(fields, values)
                if expression:
                    self.set_filter(expression)

        ttk.Button(top, text="Run", command=run, style="PV.Tool.TButton").grid(row=1, column=7, pady=(6, 0))
        result.bind("<Double-1>", use)
        run()

    def theme_designer(self) -> None:
        window = self._dialog("Theme designer", "460x640")
        base = self.theme
        working = {key: getattr(base, key) for key in _COLOUR_FIELDS}
        top = ttk.Frame(window, style="PV.TFrame", padding=8)
        top.pack(fill="x")
        ttk.Label(top, text="Name", style="PV.TLabel").pack(side="left")
        name_var = tk.StringVar(value="My theme")
        tk.Entry(top, textvariable=name_var, width=24, background=self.theme.entry, foreground=self.theme.text,
                 insertbackground=self.theme.text, relief="flat").pack(side="left", padx=6, ipady=3)
        dark_var = tk.BooleanVar(value=base.dark)
        ttk.Checkbutton(top, text="Dark", variable=dark_var).pack(side="left")
        listing = ttk.Treeview(window, columns=("colour",), show="tree headings", style="PV.Treeview", height=24)
        listing.heading("#0", text="Colour")
        listing.heading("colour", text="Value")
        listing.column("colour", width=100, anchor="w")
        listing.pack(fill="both", expand=True, padx=8)
        message = ttk.Label(window, style="PV.TLabel", padding=8)
        message.pack(fill="x")

        def build() -> Theme:
            from dataclasses import replace
            return replace(base, name=name_var.get().strip(), dark=dark_var.get(), **working)

        def fill() -> None:
            listing.delete(*listing.get_children())
            for key in _COLOUR_FIELDS:
                listing.insert("", "end", iid=key, text=key.replace("_", " "), values=(working[key],))
                listing.tag_configure(key, background=working[key], foreground=row_colours_text(working[key]))
                listing.item(key, tags=(key,))

        def row_colours_text(colour: str) -> str:
            from .packet_themes import text_for
            return text_for(colour)

        def edit(_event=None) -> None:
            selection = listing.selection()
            if not selection:
                return
            chosen = colorchooser.askcolor(color=working[selection[0]], parent=window)[1]
            if chosen:
                working[selection[0]] = chosen.lower()
                fill()
                self.apply_theme(build())

        def save() -> None:
            try:
                theme = build()
                save_personal_theme(theme, self.theme_dir)
            except (OSError, ValueError) as error:
                message.configure(text=str(error))
                return
            self.personal = load_personal_themes(self.theme_dir)
            self._rebuild_theme_menu()
            self.theme_var.set(theme.name)
            self.appearance_var.set("dark" if theme.dark else "light")
            self._change_theme()
            message.configure(text=f"Saved theme {theme.name!r}.")

        listing.bind("<Double-1>", edit)
        bar = ttk.Frame(window, style="PV.TFrame", padding=8)
        bar.pack(fill="x")
        ttk.Button(bar, text="Edit colour\u2026", command=edit, style="PV.Tool.TButton").pack(side="left")
        ttk.Button(bar, text="Save theme", command=save, style="PV.Tool.TButton").pack(side="left", padx=6)
        ttk.Button(bar, text="Close", command=lambda: (self.apply_theme(), window.destroy()),
                   style="PV.Tool.TButton").pack(side="right")
        fill()

    # ---- file operations ----------------------------------------------------------

    def save_capture(self) -> None:
        destination = filedialog.asksaveasfilename(
            parent=self, initialfile=self.capture.name,
            filetypes=[("Capture", "*.pcap *.pcapng"), ("gzip-compressed capture", "*.gz"),
                       ("Zstandard-compressed capture", "*.zst"), ("All files", "*")])
        if not destination:
            return
        try:
            save_capture_copy(self.capture, Path(destination))
        except (OSError, ValueError, RuntimeError) as error:
            messagebox.showerror("Save failed", str(error), parent=self)

    def export_csv(self) -> None:
        destination = filedialog.asksaveasfilename(parent=self, defaultextension=".csv",
                                                   initialfile=f"{self.capture.stem}.csv",
                                                   filetypes=[("CSV", "*.csv"), ("All files", "*")])
        if not destination:
            return
        bom = messagebox.askyesno("Export CSV", "Add a UTF-8 byte order mark? Excel needs it to show "
                                  "non-ASCII text correctly; most other tools do not.", parent=self)
        try:
            Path(destination).write_bytes(stats.packets_csv(self.shown, self.processes, self.tags.as_dict(), bom))
        except OSError as error:
            messagebox.showerror("Export failed", str(error), parent=self)

    def show_shortcuts(self) -> None:
        messagebox.showinfo("Keyboard shortcuts", "Ctrl+/  display filter\nCtrl+F  find   F3  find next\n"
                            "Ctrl+G  go to packet\nCtrl+T  tag packet\nCtrl+Home/End  first/last\n"
                            "Ctrl+Up/Down  previous/next\nCtrl++  Ctrl+-  Ctrl+0  zoom\nCtrl+S  save capture",
                            parent=self)

    def show_limits(self) -> None:
        messagebox.showinfo("What this viewer does not do",
                            "QUIC and HTTP/3 are labelled from unencrypted header bits only; payloads are not "
                            "decrypted or decoded.\n\nProcess names come from a snapshot of this computer's open "
                            "sockets, so they only apply to traffic captured here, recently.\n\nPacket bytes are "
                            "limited to the first 512 bytes of each packet.", parent=self)
