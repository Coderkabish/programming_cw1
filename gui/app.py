"""Polished form-based desktop interface for the steganography platform."""

from __future__ import annotations

import os
import time
import tkinter as tk
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText
from typing import Any, Callable

from core.content import PayloadContent, PayloadKind
from core.errors import NoHiddenMessageError, SteganographyError
from core.lsb_stego import ImageInfo, LSBSteganography
from core.payload import MIN_PASSWORD_LENGTH, PayloadCodec
from core.persistence import DatabaseManager, OperationRecord
from gui.theme import (
    COLORS,
    FONT_BODY,
    FONT_LABEL,
    FONT_MONO,
    FONT_SECTION,
    FONT_SMALL,
    FONT_TITLE,
    configure_theme,
)

IMAGE_FILE_TYPES = (
    ("Image files", "*.png *.bmp *.jpg *.jpeg *.webp *.tif *.tiff"),
    ("All files", "*.*"),
)


def format_bytes(value: int) -> str:
    """Format an integer byte count for compact UI labels."""
    if value < 1024:
        return f"{value:,} B"
    if value < 1024**2:
        return f"{value / 1024:.1f} KB"
    return f"{value / 1024**2:.1f} MB"


class SteganographyApp:
    """Coordinate the Tk interface, background work, and persistence layer."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("CipherCanvas - Image Steganography")
        self.root.geometry("1060x760")
        self.root.minsize(920, 680)
        configure_theme(root)

        self.db = DatabaseManager()
        self.executor = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="steganography-worker"
        )
        self._busy = False
        self._encode_info: ImageInfo | None = None
        self._selected_source_bytes = 0
        self._last_decoded_payload: PayloadContent | None = None
        self._action_buttons: list[ttk.Button] = []

        self._build_shell()
        self._build_encode_tab()
        self._build_decode_tab()
        self._build_history_tab()
        self._build_algorithm_tab()
        self._bind_shortcuts()
        self._refresh_history()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.encode_text.focus_set()

    def _build_shell(self) -> None:
        shell = ttk.Frame(self.root, style="App.TFrame", padding=(28, 22, 28, 12))
        shell.pack(fill="both", expand=True)

        header = ttk.Frame(shell, style="App.TFrame")
        header.pack(fill="x")
        title_block = ttk.Frame(header, style="App.TFrame")
        title_block.pack(side="left", fill="x", expand=True)
        tk.Label(
            title_block,
            text="CipherCanvas",
            bg=COLORS["canvas"],
            fg=COLORS["text"],
            font=FONT_TITLE,
        ).pack(anchor="w")
        tk.Label(
            title_block,
            text="Hide verified text, files, or complete folders inside lossless images.",
            bg=COLORS["canvas"],
            fg=COLORS["muted"],
            font=FONT_BODY,
        ).pack(anchor="w", pady=(3, 0))
        tk.Label(
            header,
            text="LSB  /  BINARY  /  AES-256-GCM",
            bg=COLORS["accent_soft"],
            fg=COLORS["accent"],
            font=FONT_LABEL,
            padx=13,
            pady=8,
        ).pack(side="right", anchor="n", pady=(5, 0))

        self.notebook = ttk.Notebook(shell)
        self.notebook.pack(fill="both", expand=True, pady=(14, 0))
        self.notebook.bind("<<NotebookTabChanged>>", self._on_tab_changed)

        self.encode_tab = ttk.Frame(self.notebook, style="App.TFrame")
        self.decode_tab = ttk.Frame(self.notebook, style="App.TFrame")
        self.history_tab = ttk.Frame(self.notebook, style="App.TFrame")
        self.algorithm_tab = ttk.Frame(self.notebook, style="App.TFrame")
        self.notebook.add(self.encode_tab, text="Encode")
        self.notebook.add(self.decode_tab, text="Decode")
        self.notebook.add(self.history_tab, text="History")
        self.notebook.add(self.algorithm_tab, text="How it works")

        footer = ttk.Frame(shell, style="App.TFrame")
        footer.pack(fill="x", pady=(10, 0))
        self.status_text = tk.StringVar(value="Ready")
        self.status_label = tk.Label(
            footer,
            textvariable=self.status_text,
            bg=COLORS["canvas"],
            fg=COLORS["muted"],
            font=FONT_SMALL,
            anchor="w",
        )
        self.status_label.pack(side="left", fill="x", expand=True)
        self.busy_progress = ttk.Progressbar(
            footer,
            style="Busy.Horizontal.TProgressbar",
            mode="indeterminate",
            length=150,
        )

    def _card(
        self,
        parent: tk.Misc,
        title: str,
        description: str = "",
        *,
        padding: int = 18,
    ) -> tuple[tk.Frame, tk.Frame]:
        card = tk.Frame(
            parent,
            bg=COLORS["surface"],
            highlightbackground=COLORS["border"],
            highlightcolor=COLORS["border"],
            highlightthickness=1,
            bd=0,
        )
        header = tk.Frame(card, bg=COLORS["surface"])
        header.pack(fill="x", padx=padding, pady=(padding, 0))
        tk.Label(
            header,
            text=title,
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=FONT_SECTION,
        ).pack(anchor="w")
        if description:
            tk.Label(
                header,
                text=description,
                bg=COLORS["surface"],
                fg=COLORS["muted"],
                font=FONT_SMALL,
                justify="left",
                wraplength=680,
            ).pack(anchor="w", pady=(4, 0))
        body = tk.Frame(card, bg=COLORS["surface"])
        body.pack(fill="both", expand=True, padx=padding, pady=padding)
        return card, body

    def _field_label(self, parent: tk.Misc, text: str) -> tk.Label:
        return tk.Label(
            parent,
            text=text,
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=FONT_LABEL,
        )

    def _build_encode_tab(self) -> None:
        tab = self.encode_tab
        tab.columnconfigure(0, weight=3)
        tab.columnconfigure(1, weight=2)
        tab.rowconfigure(1, weight=1)

        source_card, source = self._card(
            tab,
            "1. Choose a carrier image",
            "JPEG, WebP, TIFF, PNG and BMP are accepted as carriers. Output is always lossless.",
        )
        source_card.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(10, 12))
        source.columnconfigure(0, weight=1)
        self.encode_path = tk.StringVar()
        ttk.Entry(source, textvariable=self.encode_path, state="readonly").grid(
            row=0, column=0, sticky="ew", padx=(0, 10)
        )
        ttk.Button(
            source,
            text="Choose image",
            style="Secondary.TButton",
            command=self._browse_encode_image,
        ).grid(row=0, column=1)
        self.encode_image_meta = tk.Label(
            source,
            text="No image selected",
            bg=COLORS["surface"],
            fg=COLORS["subtle"],
            font=FONT_SMALL,
        )
        self.encode_image_meta.grid(
            row=1, column=0, columnspan=2, sticky="w", pady=(9, 0)
        )

        message_card, message_body = self._card(
            tab,
            "2. Choose what to hide",
            "Embed text, one binary file, or a compressed folder tree.",
        )
        message_card.grid(row=1, column=0, sticky="nsew", padx=(0, 6), pady=(0, 12))
        message_body.rowconfigure(1, weight=1)
        message_body.columnconfigure(0, weight=1)

        mode_selector = tk.Frame(message_body, bg=COLORS["surface"])
        mode_selector.grid(row=0, column=0, sticky="ew", pady=(0, 11))
        self.payload_mode = tk.StringVar(value="Text")
        for label in ("Text", "File", "Folder"):
            ttk.Radiobutton(
                mode_selector,
                text=label,
                value=label,
                variable=self.payload_mode,
                command=self._on_payload_mode_changed,
            ).pack(side="left", padx=(0, 18))

        self.encode_text = ScrolledText(
            message_body,
            height=10,
            wrap="word",
            font=FONT_BODY,
            bg="#FBFCFE",
            fg=COLORS["text"],
            insertbackground=COLORS["text"],
            selectbackground=COLORS["accent_soft"],
            relief="flat",
            highlightbackground=COLORS["border"],
            highlightcolor=COLORS["accent"],
            highlightthickness=1,
            padx=12,
            pady=10,
        )
        self.encode_text.grid(row=1, column=0, sticky="nsew")
        self.encode_text.bind("<KeyRelease>", self._update_capacity_meter)

        self.payload_source_panel = tk.Frame(message_body, bg=COLORS["surface"])
        self.payload_source_panel.grid(row=1, column=0, sticky="nsew")
        self.payload_source_panel.columnconfigure(0, weight=1)
        self.payload_source_path = tk.StringVar()
        ttk.Entry(
            self.payload_source_panel,
            textvariable=self.payload_source_path,
            state="readonly",
        ).grid(row=0, column=0, sticky="ew", padx=(0, 9))
        self.payload_choose_button = ttk.Button(
            self.payload_source_panel,
            text="Choose file",
            style="Secondary.TButton",
            command=self._choose_payload_source,
        )
        self.payload_choose_button.grid(row=0, column=1)
        self.payload_source_meta = tk.Label(
            self.payload_source_panel,
            text="No file selected",
            bg=COLORS["surface"],
            fg=COLORS["subtle"],
            font=FONT_SMALL,
            justify="left",
            wraplength=520,
        )
        self.payload_source_meta.grid(
            row=1, column=0, columnspan=2, sticky="w", pady=(12, 0)
        )
        tk.Label(
            self.payload_source_panel,
            text=(
                "Folders are compressed before embedding. Symbolic links are rejected, "
                "and extraction is confined to the folder you choose."
            ),
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=FONT_SMALL,
            justify="left",
            wraplength=520,
        ).grid(row=2, column=0, columnspan=2, sticky="w", pady=(18, 0))
        self.payload_source_panel.grid_remove()

        meter = tk.Frame(message_body, bg=COLORS["surface"])
        meter.grid(row=2, column=0, sticky="ew", pady=(11, 0))
        meter.columnconfigure(0, weight=1)
        self.capacity_bar = ttk.Progressbar(
            meter,
            mode="determinate",
            maximum=100,
            style="Capacity.Horizontal.TProgressbar",
        )
        self.capacity_bar.grid(row=0, column=0, sticky="ew", padx=(0, 12))
        self.capacity_text = tk.Label(
            meter,
            text="0 B / select an image",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=FONT_SMALL,
        )
        self.capacity_text.grid(row=0, column=1)

        security_card, security = self._card(
            tab,
            "3. Protect the payload",
            "Encryption is optional. Integrity checking is always enabled.",
        )
        security_card.grid(row=1, column=1, sticky="nsew", padx=(6, 0), pady=(0, 12))
        security.columnconfigure(0, weight=1)
        self.encrypt_enabled = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            security,
            text="Encrypt with AES-256-GCM",
            variable=self.encrypt_enabled,
            command=self._toggle_encode_security,
        ).grid(row=0, column=0, sticky="w")
        tk.Label(
            security,
            text="Authenticated encryption keeps the message private and detects tampering.",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=FONT_SMALL,
            justify="left",
            wraplength=310,
        ).grid(row=1, column=0, sticky="w", pady=(7, 15))

        self.encode_password_panel = tk.Frame(security, bg=COLORS["surface"])
        self.encode_password_panel.grid(row=2, column=0, sticky="ew")
        self.encode_password_panel.columnconfigure(0, weight=1)
        self._field_label(self.encode_password_panel, "Password").grid(
            row=0, column=0, sticky="w"
        )
        self.encode_password = tk.StringVar()
        self.encode_password_entry = ttk.Entry(
            self.encode_password_panel,
            textvariable=self.encode_password,
            show="•",
        )
        self.encode_password_entry.grid(row=1, column=0, sticky="ew", pady=(5, 11))
        self._field_label(self.encode_password_panel, "Confirm password").grid(
            row=2, column=0, sticky="w"
        )
        self.encode_password_confirm = tk.StringVar()
        self.encode_confirm_entry = ttk.Entry(
            self.encode_password_panel,
            textvariable=self.encode_password_confirm,
            show="•",
        )
        self.encode_confirm_entry.grid(row=3, column=0, sticky="ew", pady=(5, 8))
        self.show_encode_password = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            self.encode_password_panel,
            text="Show passwords",
            variable=self.show_encode_password,
            command=self._toggle_encode_password_visibility,
        ).grid(row=4, column=0, sticky="w")
        self.encode_password_panel.grid_remove()

        actions = ttk.Frame(tab, style="App.TFrame")
        actions.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(0, 5))
        ttk.Button(
            actions,
            text="Reset form",
            style="Secondary.TButton",
            command=self._reset_encode_form,
        ).pack(side="left")
        self.encode_button = ttk.Button(
            actions,
            text="Create protected image",
            style="Primary.TButton",
            command=self._start_encode,
        )
        self.encode_button.pack(side="right")
        self._action_buttons.append(self.encode_button)

    def _build_decode_tab(self) -> None:
        tab = self.decode_tab
        tab.columnconfigure(0, weight=2)
        tab.columnconfigure(1, weight=3)
        tab.rowconfigure(0, weight=1)

        left = ttk.Frame(tab, style="App.TFrame")
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 6), pady=(10, 5))
        left.columnconfigure(0, weight=1)

        source_card, source = self._card(
            left,
            "1. Choose a stego image",
            "CipherCanvas checks the signature before attempting to reveal content.",
        )
        source_card.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        source.columnconfigure(0, weight=1)
        self.decode_path = tk.StringVar()
        ttk.Entry(source, textvariable=self.decode_path, state="readonly").grid(
            row=0, column=0, columnspan=2, sticky="ew"
        )
        ttk.Button(
            source,
            text="Choose image",
            style="Secondary.TButton",
            command=self._browse_decode_image,
        ).grid(row=1, column=0, sticky="w", pady=(10, 0))
        self.decode_image_meta = tk.Label(
            source,
            text="No image selected",
            bg=COLORS["surface"],
            fg=COLORS["subtle"],
            font=FONT_SMALL,
            justify="left",
            wraplength=350,
        )
        self.decode_image_meta.grid(row=2, column=0, sticky="w", pady=(10, 0))

        options_card, options = self._card(
            left,
            "2. Decoding options",
            "A password is only required when the payload metadata says it is encrypted.",
        )
        options_card.grid(row=1, column=0, sticky="ew")
        options.columnconfigure(0, weight=1)
        self._field_label(options, "Password (if encrypted)").grid(
            row=0, column=0, sticky="w"
        )
        password_row = tk.Frame(options, bg=COLORS["surface"])
        password_row.grid(row=1, column=0, sticky="ew", pady=(6, 13))
        password_row.columnconfigure(0, weight=1)
        self.decode_password = tk.StringVar()
        self.decode_password_entry = ttk.Entry(
            password_row, textvariable=self.decode_password, show="•"
        )
        self.decode_password_entry.grid(row=0, column=0, sticky="ew")
        self.show_decode_password = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            options,
            text="Show password",
            variable=self.show_decode_password,
            command=self._toggle_decode_password_visibility,
        ).grid(row=2, column=0, sticky="w")
        self.allow_legacy = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            options,
            text="Decode an image made by version 1 (legacy mode)",
            variable=self.allow_legacy,
        ).grid(row=3, column=0, sticky="w", pady=(10, 0))
        self.decode_button = ttk.Button(
            options,
            text="Reveal verified payload",
            style="Primary.TButton",
            command=self._start_decode,
        )
        self.decode_button.grid(row=4, column=0, sticky="ew", pady=(18, 0))
        self._action_buttons.append(self.decode_button)

        result_card, result = self._card(
            tab,
            "Decoded payload",
            "Text is shown here. Files and folders can be safely extracted after verification.",
        )
        result_card.grid(row=0, column=1, sticky="nsew", padx=(6, 0), pady=(10, 5))
        result.rowconfigure(0, weight=1)
        result.columnconfigure(0, weight=1)
        self.decode_text = ScrolledText(
            result,
            wrap="word",
            font=FONT_BODY,
            bg="#FBFCFE",
            fg=COLORS["text"],
            relief="flat",
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=12,
            pady=10,
            state="disabled",
        )
        self.decode_text.grid(row=0, column=0, sticky="nsew")
        result_actions = tk.Frame(result, bg=COLORS["surface"])
        result_actions.grid(row=1, column=0, sticky="ew", pady=(12, 0))
        self.copy_button = ttk.Button(
            result_actions,
            text="Copy text",
            style="Secondary.TButton",
            command=self._copy_decoded_text,
            state="disabled",
        )
        self.copy_button.pack(side="left")
        self.save_payload_button = ttk.Button(
            result_actions,
            text="Save payload",
            style="Secondary.TButton",
            command=self._save_decoded_payload,
            state="disabled",
        )
        self.save_payload_button.pack(side="left", padx=(8, 0))
        ttk.Button(
            result_actions,
            text="Clear",
            style="Secondary.TButton",
            command=self._clear_decoded_payload,
        ).pack(side="right")

    def _build_history_tab(self) -> None:
        tab = self.history_tab
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(2, weight=1)

        stats = ttk.Frame(tab, style="App.TFrame")
        stats.grid(row=0, column=0, sticky="ew", pady=(10, 12))
        for column in range(4):
            stats.columnconfigure(column, weight=1)
        self.stat_labels: dict[str, tk.Label] = {}
        stat_definitions = (
            ("total", "Total operations"),
            ("successful", "Successful"),
            ("encoded", "Images encoded"),
            ("encrypted", "Encrypted actions"),
        )
        for column, (key, label) in enumerate(stat_definitions):
            card = tk.Frame(
                stats,
                bg=COLORS["surface"],
                highlightbackground=COLORS["border"],
                highlightthickness=1,
            )
            card.grid(
                row=0,
                column=column,
                sticky="ew",
                padx=(0 if column == 0 else 5, 0 if column == 3 else 5),
            )
            value_label = tk.Label(
                card,
                text="0",
                bg=COLORS["surface"],
                fg=COLORS["text"],
                font=("Helvetica Neue", 22, "bold"),
            )
            value_label.pack(anchor="w", padx=16, pady=(13, 0))
            tk.Label(
                card,
                text=label,
                bg=COLORS["surface"],
                fg=COLORS["muted"],
                font=FONT_SMALL,
            ).pack(anchor="w", padx=16, pady=(1, 13))
            self.stat_labels[key] = value_label

        filters = ttk.Frame(tab, style="App.TFrame")
        filters.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        filters.columnconfigure(0, weight=1)
        self.history_query = tk.StringVar()
        search = ttk.Entry(filters, textvariable=self.history_query)
        search.grid(row=0, column=0, sticky="ew", padx=(0, 8))
        search.bind("<Return>", lambda _event: self._refresh_history())
        self.history_action = tk.StringVar(value="All")
        action_filter = ttk.Combobox(
            filters,
            textvariable=self.history_action,
            values=("All", "Encode", "Decode"),
            state="readonly",
            width=10,
        )
        action_filter.grid(row=0, column=1, padx=(0, 8))
        action_filter.bind(
            "<<ComboboxSelected>>", lambda _event: self._refresh_history()
        )
        self.history_status = tk.StringVar(value="All")
        status_filter = ttk.Combobox(
            filters,
            textvariable=self.history_status,
            values=("All", "Success", "Failed"),
            state="readonly",
            width=10,
        )
        status_filter.grid(row=0, column=2, padx=(0, 8))
        status_filter.bind(
            "<<ComboboxSelected>>", lambda _event: self._refresh_history()
        )
        ttk.Button(
            filters,
            text="Refresh",
            style="Secondary.TButton",
            command=self._refresh_history,
        ).grid(row=0, column=3, padx=(0, 8))
        ttk.Button(
            filters,
            text="Export CSV",
            style="Secondary.TButton",
            command=self._export_history,
        ).grid(row=0, column=4, padx=(0, 8))
        ttk.Button(
            filters,
            text="Clear history",
            style="Danger.TButton",
            command=self._clear_history,
        ).grid(row=0, column=5)

        table_card = tk.Frame(
            tab,
            bg=COLORS["surface"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        table_card.grid(row=2, column=0, sticky="nsew")
        table_card.rowconfigure(0, weight=1)
        table_card.columnconfigure(0, weight=1)
        columns = (
            "timestamp",
            "action",
            "image",
            "bytes",
            "protected",
            "status",
            "duration",
        )
        self.history_tree = ttk.Treeview(
            table_card, columns=columns, show="headings", selectmode="browse"
        )
        headings = {
            "timestamp": "Date / time",
            "action": "Action",
            "image": "Image",
            "bytes": "Content",
            "protected": "Encrypted",
            "status": "Status",
            "duration": "Time",
        }
        widths = {
            "timestamp": 170,
            "action": 75,
            "image": 260,
            "bytes": 85,
            "protected": 85,
            "status": 80,
            "duration": 75,
        }
        for column in columns:
            self.history_tree.heading(column, text=headings[column])
            self.history_tree.column(
                column,
                width=widths[column],
                minwidth=60,
                anchor="w" if column in {"timestamp", "image"} else "center",
            )
        self.history_tree.tag_configure("Failed", foreground=COLORS["danger"])
        self.history_tree.tag_configure("Success", foreground=COLORS["text"])
        scrollbar = ttk.Scrollbar(
            table_card, orient="vertical", command=self.history_tree.yview
        )
        self.history_tree.configure(yscrollcommand=scrollbar.set)
        self.history_tree.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")
        self.history_tree.bind("<<TreeviewSelect>>", self._show_history_detail)
        self._history_records: dict[str, OperationRecord] = {}
        self.history_detail = tk.Label(
            table_card,
            text="Select a row to view its full path and details.",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=FONT_SMALL,
            anchor="w",
            justify="left",
            padx=12,
            pady=9,
        )
        self.history_detail.grid(row=1, column=0, columnspan=2, sticky="ew")

    def _build_algorithm_tab(self) -> None:
        tab = self.algorithm_tab
        tab.columnconfigure(0, weight=1)
        tab.columnconfigure(1, weight=1)
        tab.rowconfigure(0, weight=1)
        tab.rowconfigure(1, weight=1)
        cards = (
            (
                0,
                0,
                "Custom bit structure",
                "BitBuffer converts arbitrary text, file and archive bytes with bit shifts and masks. It avoids bin() and formatting shortcuts, keeping the core logic explicit and testable.",
            ),
            (
                0,
                1,
                "Versioned payload",
                "The STG2 header stores version, content type, exact length, salt and nonce. A protected envelope preserves file names and distinguishes text, files and folders.",
            ),
            (
                1,
                0,
                "LSB substitution",
                "Each payload bit replaces one least-significant RGB bit. A colour channel changes by at most 1, and alpha transparency is preserved for PNG carriers.",
            ),
            (
                1,
                1,
                "Efficiency and reliability",
                "Encoding and decoding are O(b) for b embedded bits and stop after the exact payload length. Atomic output prevents partially written files; work runs off the UI thread.",
            ),
        )
        for row, column, title, body_text in cards:
            card, body = self._card(tab, title)
            card.grid(
                row=row,
                column=column,
                sticky="nsew",
                padx=(0 if column == 0 else 6, 6 if column == 0 else 0),
                pady=(10 if row == 0 else 6, 6 if row == 0 else 5),
            )
            tk.Label(
                body,
                text=body_text,
                bg=COLORS["surface"],
                fg=COLORS["muted"],
                font=FONT_BODY,
                justify="left",
                wraplength=410,
            ).pack(anchor="nw")
            if title == "LSB substitution":
                tk.Label(
                    body,
                    text="channel = (channel & 11111110) | secret_bit",
                    bg="#F1F5F9",
                    fg=COLORS["accent"],
                    font=FONT_MONO,
                    padx=10,
                    pady=8,
                ).pack(anchor="w", pady=(15, 0))

    def _on_payload_mode_changed(self) -> None:
        """Swap the payload input without changing the carrier or security state."""
        mode = self.payload_mode.get()
        self.payload_source_path.set("")
        self._selected_source_bytes = 0
        if mode == "Text":
            self.payload_source_panel.grid_remove()
            self.encode_text.grid()
            self.encode_text.focus_set()
        else:
            self.encode_text.grid_remove()
            self.payload_source_panel.grid()
            self.payload_choose_button.configure(text=f"Choose {mode.lower()}")
            self.payload_source_meta.configure(
                text=f"No {mode.lower()} selected", fg=COLORS["subtle"]
            )
        self._refresh_encode_image_meta()
        self._update_capacity_meter()

    def _choose_payload_source(self) -> None:
        """Choose and inspect a single file or a complete folder."""
        mode = self.payload_mode.get()
        if mode == "File":
            selected = filedialog.askopenfilename(
                parent=self.root,
                title="Choose a file to hide",
                filetypes=(("All files", "*.*"),),
            )
        else:
            selected = filedialog.askdirectory(
                parent=self.root,
                title="Choose a folder to hide",
                mustexist=True,
            )
        if not selected:
            return

        path = Path(selected)
        try:
            if mode == "File":
                if not path.is_file():
                    raise FileNotFoundError(f"Payload file not found: {path}")
                size = path.stat().st_size
                detail = f"{path.name}  •  {format_bytes(size)}"
            else:
                size, entries = PayloadContent.estimate_folder_size(path)
                detail = (
                    f"{path.name}  •  {entries:,} entries  •  "
                    f"{format_bytes(size)} before compression"
                )
        except (OSError, ValueError) as exc:
            messagebox.showerror("Payload unavailable", str(exc), parent=self.root)
            return

        self.payload_source_path.set(str(path))
        self._selected_source_bytes = size
        self.payload_source_meta.configure(text=detail, fg=COLORS["success"])
        self._refresh_encode_image_meta()
        self._update_capacity_meter()
        self.status_text.set(f"{mode} payload ready")

    def _payload_name(self) -> str:
        if self.payload_mode.get() == "Text" or not self.payload_source_path.get():
            return ""
        return Path(self.payload_source_path.get()).name

    def _payload_used_bytes(self) -> int:
        if self.payload_mode.get() == "Text":
            return len(self.encode_text.get("1.0", "end-1c").encode("utf-8"))
        return self._selected_source_bytes

    def _refresh_encode_image_meta(self) -> None:
        if self._encode_info is None:
            return
        maximum = self._encode_info.content_capacity(
            self.encrypt_enabled.get(), self._payload_name()
        )
        self.encode_image_meta.configure(
            text=(
                f"{self._encode_info.width:,} x {self._encode_info.height:,}  •  "
                f"{self._encode_info.image_format} / {self._encode_info.mode}  •  "
                f"up to {format_bytes(maximum)} of content"
            ),
            fg=COLORS["success"],
        )

    def _browse_encode_image(self) -> None:
        path = filedialog.askopenfilename(
            parent=self.root,
            title="Choose a carrier image",
            filetypes=IMAGE_FILE_TYPES,
        )
        if not path:
            return
        try:
            info = LSBSteganography.inspect_image(path)
        except (OSError, SteganographyError) as exc:
            messagebox.showerror("Image unavailable", str(exc), parent=self.root)
            return
        self.encode_path.set(path)
        self._encode_info = info
        self._refresh_encode_image_meta()
        self._update_capacity_meter()
        self.status_text.set("Carrier image ready")

    def _browse_decode_image(self) -> None:
        path = filedialog.askopenfilename(
            parent=self.root,
            title="Choose a stego image",
            filetypes=(("Lossless images", "*.png *.bmp"), ("All files", "*.*")),
        )
        if not path:
            return
        self.decode_path.set(path)
        try:
            payload = LSBSteganography.inspect_payload(path)
            protection = "AES-GCM encrypted" if payload.encrypted else "CRC32 verified"
            self.decode_image_meta.configure(
                text=(
                    f"CipherCanvas v{payload.version} {payload.kind.label.lower()} payload  •  "
                    f"{protection}\nProtected content: approximately "
                    f"{format_bytes(payload.stored_bytes)}"
                ),
                fg=COLORS["success"],
            )
        except NoHiddenMessageError:
            self.decode_image_meta.configure(
                text="No current-format signature found. Enable legacy mode only for images made by version 1.",
                fg=COLORS["warning"],
            )
        except (OSError, SteganographyError) as exc:
            self.decode_image_meta.configure(text=str(exc), fg=COLORS["danger"])
        self.status_text.set("Stego image selected")

    def _toggle_encode_security(self) -> None:
        if self.encrypt_enabled.get():
            if not PayloadCodec.encryption_available():
                self.encrypt_enabled.set(False)
                messagebox.showerror(
                    "Encryption unavailable",
                    "Install the cryptography dependency to use AES-GCM.",
                    parent=self.root,
                )
                return
            self.encode_password_panel.grid()
            self.encode_password_entry.focus_set()
        else:
            self.encode_password_panel.grid_remove()
            self.encode_password.set("")
            self.encode_password_confirm.set("")
        self._refresh_encode_image_meta()
        self._update_capacity_meter()

    def _toggle_encode_password_visibility(self) -> None:
        marker = "" if self.show_encode_password.get() else "•"
        self.encode_password_entry.configure(show=marker)
        self.encode_confirm_entry.configure(show=marker)

    def _toggle_decode_password_visibility(self) -> None:
        marker = "" if self.show_decode_password.get() else "•"
        self.decode_password_entry.configure(show=marker)

    def _update_capacity_meter(self, _event: tk.Event | None = None) -> None:
        used = self._payload_used_bytes()
        if self._encode_info is None:
            self.capacity_bar.configure(value=0)
            self.capacity_text.configure(
                text=f"{format_bytes(used)} / select an image", fg=COLORS["muted"]
            )
            return
        maximum = self._encode_info.content_capacity(
            self.encrypt_enabled.get(), self._payload_name()
        )
        percent = min(100, (used / maximum * 100) if maximum else 100)
        over_capacity = used > maximum
        estimate = " est." if self.payload_mode.get() == "Folder" else ""
        self.capacity_bar.configure(value=percent)
        self.capacity_text.configure(
            text=f"{format_bytes(used)}{estimate} / {format_bytes(maximum)}",
            fg=COLORS["danger"] if over_capacity else COLORS["muted"],
        )

    def _start_encode(self) -> None:
        image_path = self.encode_path.get()
        mode = PayloadKind[self.payload_mode.get().upper()]
        message = self.encode_text.get("1.0", "end-1c")
        source_path = self.payload_source_path.get()
        encrypted = self.encrypt_enabled.get()
        password = self.encode_password.get() if encrypted else None

        if not image_path:
            messagebox.showwarning(
                "Carrier image required",
                "Choose an image before encoding.",
                parent=self.root,
            )
            return
        if mode is PayloadKind.TEXT and not message:
            messagebox.showwarning(
                "Message required",
                "Enter a secret message before encoding.",
                parent=self.root,
            )
            return
        if mode is not PayloadKind.TEXT and not source_path:
            messagebox.showwarning(
                f"{mode.label} required",
                f"Choose a {mode.label.lower()} before encoding.",
                parent=self.root,
            )
            return
        estimated_bytes = self._payload_used_bytes()
        if self._encode_info is not None and mode is not PayloadKind.FOLDER:
            maximum = self._encode_info.content_capacity(
                encrypted, self._payload_name()
            )
            if estimated_bytes > maximum:
                messagebox.showwarning(
                    "Payload does not fit",
                    f"This carrier can hold {format_bytes(maximum)}, but the "
                    f"selected {mode.label.lower()} needs {format_bytes(estimated_bytes)}.",
                    parent=self.root,
                )
                return
        if encrypted:
            if len(password or "") < MIN_PASSWORD_LENGTH:
                messagebox.showwarning(
                    "Stronger password required",
                    f"Use at least {MIN_PASSWORD_LENGTH} characters.",
                    parent=self.root,
                )
                return
            if password != self.encode_password_confirm.get():
                messagebox.showwarning(
                    "Passwords do not match",
                    "Enter the same password in both fields.",
                    parent=self.root,
                )
                return

        output_path = filedialog.asksaveasfilename(
            parent=self.root,
            title="Save protected image",
            initialfile=f"protected_{mode.label.lower()}.png",
            defaultextension=".png",
            filetypes=(("PNG image", "*.png"), ("BMP image", "*.bmp")),
        )
        if not output_path:
            return

        def work() -> tuple[str, float, PayloadContent]:
            started = time.perf_counter()
            try:
                if mode is PayloadKind.TEXT:
                    content = PayloadContent.from_text(message)
                elif mode is PayloadKind.FILE:
                    content = PayloadContent.from_file(source_path)
                else:
                    content = PayloadContent.from_folder(source_path)
                LSBSteganography.encode_content(
                    image_path, content, output_path, password=password
                )
            except Exception as exc:
                duration = (time.perf_counter() - started) * 1000
                self.db.log_operation(
                    "Encode",
                    image_path,
                    "Failed",
                    output_path=output_path,
                    message_bytes=estimated_bytes,
                    encrypted=encrypted,
                    duration_ms=duration,
                    detail=f"{mode.label} payload: {exc}",
                )
                raise
            duration = (time.perf_counter() - started) * 1000
            self.db.log_operation(
                "Encode",
                image_path,
                "Success",
                output_path=output_path,
                message_bytes=len(content.data),
                encrypted=encrypted,
                duration_ms=duration,
                detail=(
                    f"{content.kind.label} payload • "
                    + ("Authenticated encryption" if encrypted else "CRC32 integrity")
                ),
            )
            return output_path, duration, content

        def success(result: tuple[str, float, PayloadContent]) -> None:
            destination, duration, content = result
            protection = "AES-256-GCM" if encrypted else "CRC32 integrity"
            messagebox.showinfo(
                "Protected image created",
                f"Saved to:\n{destination}\n\n{content.kind.label} • "
                f"{format_bytes(len(content.data))} • {protection} • {duration:.0f} ms",
                parent=self.root,
            )
            self.status_text.set(f"Protected image saved: {Path(destination).name}")
            self._reset_encode_form()

        task = (
            "Compressing folder and encoding..."
            if mode is PayloadKind.FOLDER
            else "Encoding and writing image..."
        )
        self._run_background(task, work, success)

    def _start_decode(self) -> None:
        image_path = self.decode_path.get()
        password = self.decode_password.get() or None
        allow_legacy = self.allow_legacy.get()
        if not image_path:
            messagebox.showwarning(
                "Stego image required",
                "Choose an image before decoding.",
                parent=self.root,
            )
            return

        def work() -> tuple[PayloadContent, float, bool]:
            started = time.perf_counter()
            encrypted = False
            try:
                try:
                    encrypted = LSBSteganography.inspect_payload(image_path).encrypted
                except NoHiddenMessageError:
                    encrypted = False
                content = LSBSteganography.decode_payload(
                    image_path, password=password, allow_legacy=allow_legacy
                )
            except Exception as exc:
                duration = (time.perf_counter() - started) * 1000
                self.db.log_operation(
                    "Decode",
                    image_path,
                    "Failed",
                    message_bytes=0,
                    encrypted=encrypted,
                    duration_ms=duration,
                    detail=str(exc),
                )
                raise
            duration = (time.perf_counter() - started) * 1000
            self.db.log_operation(
                "Decode",
                image_path,
                "Success",
                message_bytes=len(content.data),
                encrypted=encrypted,
                duration_ms=duration,
                detail=(
                    "Legacy text format"
                    if allow_legacy and not encrypted
                    else f"Verified {content.kind.label.lower()} payload"
                ),
            )
            return content, duration, encrypted

        def success(result: tuple[PayloadContent, float, bool]) -> None:
            content, duration, encrypted = result
            self._last_decoded_payload = content
            self.decode_text.configure(state="normal")
            self.decode_text.delete("1.0", tk.END)
            if content.kind is PayloadKind.TEXT:
                self.decode_text.insert("1.0", content.to_text())
                self.copy_button.configure(state="normal")
                self.save_payload_button.configure(text="Save as text")
            else:
                self.decode_text.insert(
                    "1.0",
                    f"Verified {content.kind.label.lower()} payload\n\n"
                    f"Name: {content.name}\n"
                    f"Stored size: {format_bytes(len(content.data))}\n\n"
                    f"Choose “Extract {content.kind.label.lower()}” below to save it safely.",
                )
                self.copy_button.configure(state="disabled")
                self.save_payload_button.configure(
                    text=f"Extract {content.kind.label.lower()}"
                )
            self.decode_text.configure(state="disabled")
            self.save_payload_button.configure(state="normal")
            protection = "encrypted and verified" if encrypted else "integrity verified"
            self.status_text.set(
                f"Decoded {content.kind.label.lower()} payload "
                f"({format_bytes(len(content.data))}); {protection} in {duration:.0f} ms"
            )

        self._run_background("Reading and verifying payload...", work, success)

    def _run_background(
        self,
        status: str,
        work: Callable[[], Any],
        on_success: Callable[[Any], None],
    ) -> None:
        if self._busy:
            return
        self._set_busy(True, status)
        future = self.executor.submit(work)
        self.root.after(50, self._poll_background, future, on_success)

    def _poll_background(
        self, future: Future[Any], on_success: Callable[[Any], None]
    ) -> None:
        """Poll a worker from the Tk thread so background code never touches Tk."""
        if not future.done():
            self.root.after(50, self._poll_background, future, on_success)
            return
        self._finish_background(future, on_success)

    def _finish_background(
        self, future: Future[Any], on_success: Callable[[Any], None]
    ) -> None:
        self._set_busy(False, "Ready")
        try:
            result = future.result()
        except Exception as exc:
            title = "Operation could not be completed"
            messagebox.showerror(title, str(exc), parent=self.root)
            self.status_text.set(str(exc))
            self.status_label.configure(fg=COLORS["danger"])
            self._refresh_history()
            return
        self.status_label.configure(fg=COLORS["muted"])
        on_success(result)
        self._refresh_history()

    def _set_busy(self, busy: bool, status: str) -> None:
        self._busy = busy
        self.status_text.set(status)
        for button in self._action_buttons:
            button.configure(state="disabled" if busy else "normal")
        if busy:
            self.busy_progress.pack(side="right")
            self.busy_progress.start(12)
            self.root.configure(cursor="watch")
        else:
            self.busy_progress.stop()
            self.busy_progress.pack_forget()
            self.root.configure(cursor="")

    def _reset_encode_form(self) -> None:
        self.encode_path.set("")
        self.encode_text.delete("1.0", tk.END)
        self.payload_mode.set("Text")
        self.payload_source_path.set("")
        self.payload_source_panel.grid_remove()
        self.encode_text.grid()
        self._selected_source_bytes = 0
        self.encrypt_enabled.set(False)
        self.encode_password.set("")
        self.encode_password_confirm.set("")
        self.encode_password_panel.grid_remove()
        self._encode_info = None
        self.encode_image_meta.configure(text="No image selected", fg=COLORS["subtle"])
        self._update_capacity_meter()

    def _copy_decoded_text(self) -> None:
        if (
            self._last_decoded_payload is None
            or self._last_decoded_payload.kind is not PayloadKind.TEXT
        ):
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(self._last_decoded_payload.to_text())
        self.status_text.set("Decoded text copied to the clipboard")

    def _save_decoded_payload(self) -> None:
        content = self._last_decoded_payload
        if content is None:
            return

        if content.kind is PayloadKind.TEXT:
            output_path = filedialog.asksaveasfilename(
                parent=self.root,
                title="Save decoded text",
                initialfile="decoded_message.txt",
                defaultextension=".txt",
                filetypes=(("Text file", "*.txt"), ("All files", "*.*")),
            )
            if not output_path:
                return
            try:
                Path(output_path).write_bytes(content.data)
            except OSError as exc:
                messagebox.showerror("Could not save text", str(exc), parent=self.root)
                return
            self.status_text.set(f"Decoded text saved: {Path(output_path).name}")
            return

        destination = filedialog.askdirectory(
            parent=self.root,
            title=f"Choose where to extract the {content.kind.label.lower()}",
            mustexist=True,
        )
        if not destination:
            return
        try:
            extracted = content.save_to(destination)
        except (OSError, ValueError, SteganographyError) as exc:
            messagebox.showerror("Extraction failed", str(exc), parent=self.root)
            return
        messagebox.showinfo(
            f"{content.kind.label} extracted",
            f"Saved safely to:\n{extracted}",
            parent=self.root,
        )
        self.status_text.set(f"Extracted payload: {extracted.name}")

    def _clear_decoded_payload(self) -> None:
        self._last_decoded_payload = None
        self.decode_text.configure(state="normal")
        self.decode_text.delete("1.0", tk.END)
        self.decode_text.configure(state="disabled")
        self.copy_button.configure(state="disabled")
        self.save_payload_button.configure(state="disabled", text="Save payload")

    def _refresh_history(self) -> None:
        if not hasattr(self, "history_tree"):
            return
        try:
            records = self.db.get_history(
                query=self.history_query.get(),
                action=self.history_action.get(),
                status=self.history_status.get(),
            )
            statistics = self.db.get_statistics()
        except Exception as exc:
            self.status_text.set(f"History unavailable: {exc}")
            return

        self._history_records.clear()
        for item in self.history_tree.get_children():
            self.history_tree.delete(item)
        for record in records:
            image_name = Path(record.output_path or record.image_path).name
            item_id = self.history_tree.insert(
                "",
                "end",
                values=(
                    record.timestamp,
                    record.action_type,
                    image_name,
                    format_bytes(record.message_bytes),
                    "Yes" if record.encrypted else "No",
                    record.status,
                    f"{record.duration_ms:.0f} ms",
                ),
                tags=(record.status,),
            )
            self._history_records[item_id] = record
        for key, label in self.stat_labels.items():
            label.configure(text=f"{statistics.get(key, 0):,}")

    def _show_history_detail(self, _event: tk.Event | None = None) -> None:
        selected = self.history_tree.selection()
        if not selected:
            return
        record = self._history_records.get(selected[0])
        if record is None:
            return
        target = record.output_path or record.image_path
        detail = record.detail or "No additional detail"
        self.history_detail.configure(text=f"{target}  •  {detail}")

    def _export_history(self) -> None:
        output_path = filedialog.asksaveasfilename(
            parent=self.root,
            title="Export operation history",
            initialfile="ciphercanvas_history.csv",
            defaultextension=".csv",
            filetypes=(("CSV file", "*.csv"),),
        )
        if not output_path:
            return
        try:
            count = self.db.export_history_csv(output_path)
        except OSError as exc:
            messagebox.showerror("Export failed", str(exc), parent=self.root)
            return
        self.status_text.set(f"Exported {count:,} history records")

    def _clear_history(self) -> None:
        if not messagebox.askyesno(
            "Clear operation history?",
            "This permanently removes the local audit trail. Encoded images are not deleted.",
            parent=self.root,
        ):
            return
        removed = self.db.clear_history()
        self._refresh_history()
        self.status_text.set(f"Removed {removed:,} history records")

    def _on_tab_changed(self, _event: tk.Event | None = None) -> None:
        if self.notebook.select() == str(self.history_tab):
            self._refresh_history()

    def _bind_shortcuts(self) -> None:
        self.root.bind_all("<Control-e>", lambda _event: self._start_encode())
        self.root.bind_all("<Control-d>", lambda _event: self._start_decode())
        if os.name == "posix":
            self.root.bind_all("<Command-e>", lambda _event: self._start_encode())
            self.root.bind_all("<Command-d>", lambda _event: self._start_decode())

    def _on_close(self) -> None:
        self.executor.shutdown(wait=False, cancel_futures=True)
        self.root.destroy()


def main() -> None:
    """Launch the desktop application."""
    root = tk.Tk()
    SteganographyApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
