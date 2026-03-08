import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from tkinter.scrolledtext import ScrolledText
import os

from core.lsb_stego import LSBSteganography
from core.persistence import DatabaseManager

class SteganographyApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Image Steganography Tool")
        self.root.geometry("700x550")
        self.root.configure(bg="#f0f0f5")
        
        # Style configuration
        self.style = ttk.Style()
        self.style.theme_use('clam')
        self.style.configure("TNotebook", background="#f0f0f5")
        self.style.configure("TNotebook.Tab", background="#e0e0e5", padding=[15, 5], font=('Helvetica', 10, 'bold'))
        self.style.map("TNotebook.Tab", background=[("selected", "#ffffff")])
        self.style.configure("TFrame", background="#ffffff")
        self.style.configure("TButton", font=('Helvetica', 10), padding=5)
        self.style.configure("TLabel", background="#ffffff", font=('Helvetica', 10))
        
        self.db = DatabaseManager()

        self.notebook = ttk.Notebook(root)
        self.notebook.pack(expand=True, fill='both', padx=10, pady=10)

        # Create tabs
        self.tab_encode = ttk.Frame(self.notebook)
        self.tab_decode = ttk.Frame(self.notebook)
        self.tab_history = ttk.Frame(self.notebook)

        self.notebook.add(self.tab_encode, text='Encode Message')
        self.notebook.add(self.tab_decode, text='Decode Message')
        self.notebook.add(self.tab_history, text='Operation History')

        self._build_encode_tab()
        self._build_decode_tab()
        self._build_history_tab()

        # Bind tab change event to refresh history
        self.notebook.bind("<<NotebookTabChanged>>", self._on_tab_changed)

    def _build_encode_tab(self):
        frame = ttk.Frame(self.tab_encode, padding=20)
        frame.pack(expand=True, fill='both')

        # Image Selection
        ttk.Label(frame, text="1. Select Carrier Image (PNG/BMP suggested):").pack(anchor='w', pady=(0, 5))
        
        select_frame = ttk.Frame(frame)
        select_frame.pack(fill='x', pady=(0, 15))
        
        self.encode_img_path = tk.StringVar()
        entry_img = ttk.Entry(select_frame, textvariable=self.encode_img_path, width=50, state='readonly')
        entry_img.pack(side='left', padx=(0, 10), expand=True, fill='x')
        
        btn_browse = ttk.Button(select_frame, text="Browse", command=self._browse_encode_image)
        btn_browse.pack(side='right')

        # Secret Message Input
        ttk.Label(frame, text="2. Enter Secret Message:").pack(anchor='w', pady=(0, 5))
        self.encode_text = ScrolledText(frame, height=10, font=('Helvetica', 10))
        self.encode_text.pack(fill='both', expand=True, pady=(0, 15))

        # Encode Button
        btn_encode = ttk.Button(frame, text="Embed Message & Save Image", command=self._perform_encode, style='Accent.TButton')
        btn_encode.pack(pady=(10, 0))

    def _build_decode_tab(self):
        frame = ttk.Frame(self.tab_decode, padding=20)
        frame.pack(expand=True, fill='both')

        # Image Selection
        ttk.Label(frame, text="1. Select Stego Image to Decode:").pack(anchor='w', pady=(0, 5))
        
        select_frame = ttk.Frame(frame)
        select_frame.pack(fill='x', pady=(0, 15))
        
        self.decode_img_path = tk.StringVar()
        entry_img = ttk.Entry(select_frame, textvariable=self.decode_img_path, width=50, state='readonly')
        entry_img.pack(side='left', padx=(0, 10), expand=True, fill='x')
        
        btn_browse = ttk.Button(select_frame, text="Browse", command=self._browse_decode_image)
        btn_browse.pack(side='right')

        # Extract Button
        btn_decode = ttk.Button(frame, text="Extract Hidden Message", command=self._perform_decode)
        btn_decode.pack(pady=(10, 15))

        # Extracted Message Output
        ttk.Label(frame, text="Extracted Secret Message:").pack(anchor='w', pady=(0, 5))
        self.decode_text = ScrolledText(frame, height=10, font=('Helvetica', 10), state='disabled')
        self.decode_text.pack(fill='both', expand=True)

    def _build_history_tab(self):
        frame = ttk.Frame(self.tab_history, padding=20)
        frame.pack(expand=True, fill='both')
        
        # Setup Treeview for History
        columns = ("timestamp", "action", "image", "status")
        self.tree = ttk.Treeview(frame, columns=columns, show='headings')
        self.tree.heading("timestamp", text="Date / Time")
        self.tree.heading("action", text="Operation")
        self.tree.heading("image", text="Image Path")
        self.tree.heading("status", text="Status")
        
        self.tree.column("timestamp", width=150, anchor='center')
        self.tree.column("action", width=80, anchor='center')
        self.tree.column("image", width=350, anchor='w')
        self.tree.column("status", width=80, anchor='center')
        
        # Add scrollbar
        scrollbar = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        
        self.tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        
        self._refresh_history()

    # --- Actions ---

    def _browse_encode_image(self):
        filepath = filedialog.askopenfilename(
            title="Select Carrier Image",
            filetypes=(("Image files", "*.png *.bmp *.jpg *.jpeg"), ("All files", "*.*"))
        )
        if filepath:
            self.encode_img_path.set(filepath)

    def _browse_decode_image(self):
        filepath = filedialog.askopenfilename(
            title="Select Stego Image",
            filetypes=(("Image files", "*.png *.bmp *.jpg *.jpeg"), ("All files", "*.*"))
        )
        if filepath:
            self.decode_img_path.set(filepath)

    def _perform_encode(self):
        image_path = self.encode_img_path.get()
        secret_message = self.encode_text.get("1.0", tk.END).strip()

        if not image_path:
            messagebox.showwarning("Incomplete", "Please select a carrier image.")
            return
        if not secret_message:
            messagebox.showwarning("Incomplete", "Please enter a secret message to embed.")
            return

        output_path = filedialog.asksaveasfilename(
            title="Save Stego Image As",
            defaultextension=".png", # PNG is lossless, necessary for LSB
            initialfile="secret_image.png",
            filetypes=(("PNG files", "*.png"), ("BMP files", "*.bmp"))
        )
        if not output_path:
            return

        try:
            success = LSBSteganography.encode(image_path, secret_message, output_path)
            if success:
                self.db.log_operation("Encode", os.path.basename(output_path), "Success")
                messagebox.showinfo("Success", f"Message successfully embedded and saved to:\n{output_path}")
                self.encode_text.delete("1.0", tk.END)
                self.encode_img_path.set("")
        except Exception as e:
            self.db.log_operation("Encode", os.path.basename(image_path), "Failed")
            messagebox.showerror("Error", f"Failed to encode message:\n{e}")

    def _perform_decode(self):
        image_path = self.decode_img_path.get()
        if not image_path:
            messagebox.showwarning("Incomplete", "Please select an image to decode.")
            return

        try:
            secret_message = LSBSteganography.decode(image_path)
            if secret_message:
                self.decode_text.config(state='normal')
                self.decode_text.delete("1.0", tk.END)
                self.decode_text.insert(tk.END, secret_message)
                self.decode_text.config(state='disabled')
                
                self.db.log_operation("Decode", os.path.basename(image_path), "Success")
                messagebox.showinfo("Success", "Secret message successfully extracted!")
            else:
                self.db.log_operation("Decode", os.path.basename(image_path), "Failed")
                messagebox.showwarning("Warning", "No secret message found or image is corrupted.")
        except Exception as e:
            self.db.log_operation("Decode", os.path.basename(image_path), "Failed")
            messagebox.showerror("Error", f"Failed to decode image:\n{e}")

    def _on_tab_changed(self, event):
        """Refresh the history treeview when its tab is selected."""
        selected_tab = event.widget.select()
        tab_text = event.widget.tab(selected_tab, "text")
        
        if tab_text == 'Operation History':
            self._refresh_history()

    def _refresh_history(self):
        # Clear existing items
        for item in self.tree.get_children():
            self.tree.delete(item)
            
        # Fetch from DB and populate
        try:
            history = self.db.get_history()
            for record in history:
                # record is (id, timestamp, action_type, image_path, status)
                self.tree.insert('', 'end', values=(record[1], record[2], record[3], record[4]))
        except Exception as e:
            print(f"Failed to load history: {e}")

def main():
    root = tk.Tk()
    app = SteganographyApp(root)
    
    # Simple custom style for Accent button
    style = ttk.Style()
    style.configure('Accent.TButton', font=('Helvetica', 10, 'bold'), foreground='#0055ff')
    
    root.mainloop()

if __name__ == "__main__":
    main()
