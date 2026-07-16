"""Visual tokens and ttk styles for the CipherCanvas desktop interface."""

import tkinter as tk
from tkinter import ttk

COLORS = {
    "canvas": "#F4F7FB",
    "surface": "#FFFFFF",
    "surface_alt": "#EEF2FF",
    "border": "#D8E0EC",
    "text": "#0F172A",
    "muted": "#56657A",
    "subtle": "#7C8A9E",
    "accent": "#4F46E5",
    "accent_hover": "#4338CA",
    "accent_soft": "#E0E7FF",
    "success": "#087F5B",
    "success_soft": "#DDF7EC",
    "warning": "#B45309",
    "danger": "#C2414B",
    "danger_hover": "#A8323C",
}

FONT_BODY = ("Helvetica Neue", 11)
FONT_SMALL = ("Helvetica Neue", 10)
FONT_LABEL = ("Helvetica Neue", 11, "bold")
FONT_TITLE = ("Helvetica Neue", 24, "bold")
FONT_SECTION = ("Helvetica Neue", 14, "bold")
FONT_MONO = ("Menlo", 10)


def configure_theme(root: tk.Tk) -> ttk.Style:
    """Apply a consistent, high-contrast design system to ttk widgets."""
    root.configure(background=COLORS["canvas"])
    try:
        root.tk.call("tk", "scaling", 1.1)
    except tk.TclError:
        pass

    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure(".", font=FONT_BODY)
    style.configure("App.TFrame", background=COLORS["canvas"])
    style.configure("Surface.TFrame", background=COLORS["surface"])
    style.configure(
        "TNotebook",
        background=COLORS["canvas"],
        borderwidth=0,
        tabmargins=(0, 8, 0, 0),
    )
    style.configure(
        "TNotebook.Tab",
        background=COLORS["canvas"],
        foreground=COLORS["muted"],
        font=FONT_LABEL,
        padding=(22, 11),
        borderwidth=0,
    )
    style.map(
        "TNotebook.Tab",
        background=[("selected", COLORS["surface"])],
        foreground=[("selected", COLORS["accent"]), ("active", COLORS["text"])],
    )
    style.configure(
        "Primary.TButton",
        background=COLORS["accent"],
        foreground="#FFFFFF",
        font=FONT_LABEL,
        padding=(18, 10),
        borderwidth=0,
    )
    style.map(
        "Primary.TButton",
        background=[
            ("active", COLORS["accent_hover"]),
            ("disabled", "#A5B4FC"),
        ],
        foreground=[("disabled", "#F8FAFC")],
    )
    style.configure(
        "Secondary.TButton",
        background=COLORS["surface"],
        foreground=COLORS["text"],
        font=FONT_LABEL,
        padding=(14, 9),
        bordercolor=COLORS["border"],
        borderwidth=1,
    )
    style.map(
        "Secondary.TButton",
        background=[("active", COLORS["surface_alt"]), ("disabled", "#F1F5F9")],
        foreground=[("disabled", COLORS["subtle"])],
    )
    style.configure(
        "Danger.TButton",
        background=COLORS["surface"],
        foreground=COLORS["danger"],
        font=FONT_LABEL,
        padding=(14, 9),
        bordercolor="#F3C7CB",
        borderwidth=1,
    )
    style.map(
        "Danger.TButton",
        background=[("active", "#FFF1F2")],
        foreground=[("active", COLORS["danger_hover"])],
    )
    style.configure(
        "TEntry",
        fieldbackground=COLORS["surface"],
        foreground=COLORS["text"],
        bordercolor=COLORS["border"],
        lightcolor=COLORS["border"],
        darkcolor=COLORS["border"],
        padding=8,
    )
    style.map("TEntry", bordercolor=[("focus", COLORS["accent"])])
    style.configure(
        "TCombobox",
        fieldbackground=COLORS["surface"],
        foreground=COLORS["text"],
        bordercolor=COLORS["border"],
        padding=7,
    )
    style.configure(
        "TCheckbutton",
        background=COLORS["surface"],
        foreground=COLORS["text"],
        font=FONT_BODY,
    )
    style.map("TCheckbutton", background=[("active", COLORS["surface"])])
    style.configure(
        "TRadiobutton",
        background=COLORS["surface"],
        foreground=COLORS["text"],
        font=FONT_LABEL,
    )
    style.map(
        "TRadiobutton",
        background=[("active", COLORS["surface"])],
        foreground=[("selected", COLORS["accent"])],
    )
    style.configure(
        "Treeview",
        background=COLORS["surface"],
        fieldbackground=COLORS["surface"],
        foreground=COLORS["text"],
        bordercolor=COLORS["border"],
        rowheight=31,
        font=FONT_SMALL,
    )
    style.configure(
        "Treeview.Heading",
        background="#E9EEF7",
        foreground=COLORS["text"],
        font=FONT_LABEL,
        padding=(8, 8),
        relief="flat",
    )
    style.map("Treeview", background=[("selected", COLORS["accent_soft"])])
    style.configure(
        "Capacity.Horizontal.TProgressbar",
        background=COLORS["accent"],
        troughcolor="#E5EAF2",
        borderwidth=0,
        lightcolor=COLORS["accent"],
        darkcolor=COLORS["accent"],
    )
    style.configure(
        "Busy.Horizontal.TProgressbar",
        background=COLORS["accent"],
        troughcolor=COLORS["canvas"],
        borderwidth=0,
    )
    return style
