import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from PIL import Image
import os
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes
import struct
import zlib
import random

# --------------------------- Constants / payload format ---------------------------
MAGIC = b"STEG"
VERSION = b"\x01"
FLAG_ENCRYPTED = b"E"
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
PBKDF2_ITERS = 200_000
KEY_LEN = 32

# --------------------------- Utility functions ---------------------------
def to_binary(data):
    if isinstance(data, str):
        data = data.encode('utf-8', errors='ignore')
    if isinstance(data, (bytes, bytearray)):
        return ''.join(format(byte, '08b') for byte in data)
    if isinstance(data, int):
        return format(data, '08b')
    raise TypeError("Unsupported data type for to_binary()")

def from_bits_to_bytes(bitstring):
    if len(bitstring) % 8 != 0:
        bitstring = bitstring[:-(len(bitstring) % 8)]
    return bytes(int(bitstring[i:i+8], 2) for i in range(0, len(bitstring), 8))

# --------------------------- Compression helpers ---------------------------
def compress_data(data_bytes):
    return zlib.compress(data_bytes)

def decompress_data(data_bytes):
    return zlib.decompress(data_bytes)

# --------------------------- Encryption helpers ---------------------------
def derive_key(password, salt):
    return PBKDF2(password, salt, dkLen=KEY_LEN, count=PBKDF2_ITERS)

def encrypt_payload(plaintext_bytes, password):
    salt = get_random_bytes(SALT_SIZE)
    key = derive_key(password.encode('utf-8'), salt)
    nonce = get_random_bytes(NONCE_SIZE)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext_bytes)
    payload = salt + nonce + tag + ciphertext
    payload_len = struct.pack(">I", len(payload))  # 4-byte length prefix
    return MAGIC + VERSION + FLAG_ENCRYPTED + payload_len + payload

def try_decrypt_payload(payload_bytes, password):
    if not payload_bytes.startswith(MAGIC + VERSION):
        raise ValueError("Unrecognized payload format.")
    flag = payload_bytes[len(MAGIC)+len(VERSION):len(MAGIC)+len(VERSION)+1]
    body = payload_bytes[len(MAGIC)+len(VERSION)+1:]

    if flag != FLAG_ENCRYPTED:
        raise ValueError("Unknown or unencrypted payload format.")
    
    if len(body) < 4:
        raise ValueError("Encrypted payload too short.")
    payload_len = struct.unpack(">I", body[:4])[0]
    enc_data = body[4:4+payload_len]
    if len(enc_data) < (SALT_SIZE + NONCE_SIZE + TAG_SIZE):
        raise ValueError("Encrypted payload too short.")
    salt = enc_data[:SALT_SIZE]
    nonce = enc_data[SALT_SIZE:SALT_SIZE+NONCE_SIZE]
    tag = enc_data[SALT_SIZE+NONCE_SIZE:SALT_SIZE+NONCE_SIZE+TAG_SIZE]
    ciphertext = enc_data[SALT_SIZE+NONCE_SIZE+TAG_SIZE:]
    key = derive_key(password.encode('utf-8'), salt)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    try:
        return cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError:
        raise ValueError("Wrong password or corrupted payload.")

# --------------------------- Deterministic GA Pixel Selection ---------------------------
def ga_pixel_selection(width, height, password=""):
    indices = list(range(width * height))
    seed = sum(bytearray(password.encode('utf-8'))) if password else 0
    rng = random.Random(seed)  # deterministic RNG
    rng.shuffle(indices)
    return indices

# --------------------------- LSB encoding / decoding ---------------------------
def encode_data_into_image(img, payload_bytes, password=""):
    if img.mode != "RGB":
        img = img.convert("RGB")
    width, height = img.size
    capacity_bits = width * height * 3
    payload_bits = to_binary(payload_bytes)
    if len(payload_bits) > capacity_bits:
        raise ValueError(f"Payload too large. Capacity: {capacity_bits} bits, Needed: {len(payload_bits)} bits")
    
    pixels = list(img.getdata())
    new_pixels = pixels.copy()
    pixel_order = ga_pixel_selection(width, height, password)

    data_index = 0
    for idx in pixel_order:
        if data_index >= len(payload_bits): break
        r, g, b = new_pixels[idx]
        if data_index < len(payload_bits):
            r = (r & 0xFE) | int(payload_bits[data_index]); data_index += 1
        if data_index < len(payload_bits):
            g = (g & 0xFE) | int(payload_bits[data_index]); data_index += 1
        if data_index < len(payload_bits):
            b = (b & 0xFE) | int(payload_bits[data_index]); data_index += 1
        new_pixels[idx] = (r, g, b)

    out = Image.new("RGB", img.size)
    out.putdata(new_pixels)
    return out

def extract_bits_from_image(img, password=""):
    if img.mode != "RGB":
        img = img.convert("RGB")
    width, height = img.size
    pixels = list(img.getdata())
    pixel_order = ga_pixel_selection(width, height, password)  # deterministic GA
    bits = []
    for idx in pixel_order:
        r, g, b = pixels[idx]
        bits.extend([str(r & 1), str(g & 1), str(b & 1)])
    return "".join(bits)

# --------------------------- GUI ---------------------------
class StegApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Image Steganography Tool — LSB + AES + GA + Compression")
        self.geometry("720x520")
        self.resizable(False, False)

        notebook = ttk.Notebook(self)
        notebook.pack(fill='both', expand=True, padx=8, pady=8)

        encode_frame = ttk.Frame(notebook)
        notebook.add(encode_frame, text="Encode")
        decode_frame = ttk.Frame(notebook)
        notebook.add(decode_frame, text="Decode")

        self.build_encode_tab(encode_frame)
        self.build_decode_tab(decode_frame)

    # Encode tab
    def build_encode_tab(self, parent):
        pad = {'padx':6, 'pady':6}

        img_row = ttk.Frame(parent); img_row.pack(fill='x', **pad)
        ttk.Label(img_row, text="Cover Image:").pack(anchor='w')
        self.enc_img_path = tk.StringVar()
        ttk.Entry(img_row, textvariable=self.enc_img_path, width=70).pack(side='left', padx=(0,6))
        ttk.Button(img_row, text="Browse", command=self.browse_image_encode).pack(side='left')

        msg_row = ttk.Frame(parent); msg_row.pack(fill='x', **pad)
        ttk.Label(msg_row, text="Secret Message:").pack(anchor='w')
        self.enc_message = tk.Text(msg_row, height=6, width=86); self.enc_message.pack()

        pwd_row = ttk.Frame(parent); pwd_row.pack(fill='x', **pad)
        ttk.Label(pwd_row, text="Password:").pack(anchor='w')
        self.enc_password = tk.StringVar()
        ttk.Entry(pwd_row, textvariable=self.enc_password, show="*", width=40).pack(anchor='w')

        actions = ttk.Frame(parent); actions.pack(fill='x', **pad)
        self.enc_status = tk.StringVar(value="Ready")
        ttk.Label(actions, textvariable=self.enc_status).pack(side='left')
        ttk.Button(actions, text="Encode & Save", command=self.encode_and_save).pack(side='right')

    def browse_image_encode(self):
        fn = filedialog.askopenfilename(filetypes=[("Image files", "*.png *.bmp *.jpg *.jpeg")])
        if fn: self.enc_img_path.set(fn)

    def encode_and_save(self):
        img_path = self.enc_img_path.get()
        if not img_path:
            messagebox.showerror("Error", "Choose a cover image.")
            return

        password = self.enc_password.get().strip()
        if not password:
            messagebox.showerror("Error", "Password is mandatory for encoding.")
            return

        try: img = Image.open(img_path)
        except Exception as e:
            messagebox.showerror("Error", f"Could not open image: {e}")
            return

        payload_bytes = self.enc_message.get("1.0", tk.END).strip().encode('utf-8')
        payload_bytes = compress_data(payload_bytes)
        final_payload = encrypt_payload(payload_bytes, password)

        try: stego_img = encode_data_into_image(img, final_payload, password)
        except ValueError as e:
            messagebox.showerror("Error", str(e))
            return

        default_name = os.path.splitext(os.path.basename(img_path))[0] + "_stego.png"
        save_path = filedialog.asksaveasfilename(defaultextension=".png", initialfile=default_name,
                                                 filetypes=[("PNG", "*.png")], title="Save stego image as")
        if save_path:
            try:
                stego_img.save(save_path, format="PNG")
                self.enc_status.set(f"Saved to: {save_path}")
            except Exception as e:
                messagebox.showerror("Error", f"Could not save image: {e}")
                return
            messagebox.showinfo("Success", "Stego image saved as PNG.")

    # Decode tab
    def build_decode_tab(self, parent):
        pad = {'padx':6, 'pady':6}

        img_row = ttk.Frame(parent); img_row.pack(fill='x', **pad)
        ttk.Label(img_row, text="Stego Image:").pack(anchor='w')
        self.dec_img_path = tk.StringVar()
        ttk.Entry(img_row, textvariable=self.dec_img_path, width=70).pack(side='left', padx=(0,6))
        ttk.Button(img_row, text="Browse", command=self.browse_image_decode).pack(side='left')

        pwd_row = ttk.Frame(parent); pwd_row.pack(fill='x', **pad)
        ttk.Label(pwd_row, text="Password:").pack(anchor='w')
        self.dec_password = tk.StringVar()
        ttk.Entry(pwd_row, textvariable=self.dec_password, show="*", width=40).pack(anchor='w')

        actions = ttk.Frame(parent); actions.pack(fill='x', **pad)
        ttk.Button(actions, text="Decode", command=self.decode_image).pack(side='right')
        self.dec_status = tk.StringVar(value="Ready"); ttk.Label(actions, textvariable=self.dec_status).pack(side='left')

        out_row = ttk.Frame(parent); out_row.pack(fill='both', expand=True, **pad)
        ttk.Label(out_row, text="Decoded Output:").pack(anchor='w')
        self.dec_output = tk.Text(out_row, height=12, width=86); self.dec_output.pack()

    def browse_image_decode(self):
        fn = filedialog.askopenfilename(filetypes=[("Image files", "*.png *.bmp *.jpg *.jpeg")])
        if fn: self.dec_img_path.set(fn)

    def decode_image(self):
        img_path = self.dec_img_path.get()
        if not img_path:
            messagebox.showerror("Error", "Choose a stego image.")
            return
        try: img = Image.open(img_path)
        except Exception as e:
            messagebox.showerror("Error", f"Could not open image: {e}")
            return

        self.dec_status.set("Extracting bits...")
        password = self.dec_password.get().strip()
        if not password:
            messagebox.showwarning("Password required", "Password is mandatory to decode the payload.")
            self.dec_status.set("Password required.")
            return

        bits = extract_bits_from_image(img, password)
        raw_bytes = from_bits_to_bytes(bits)

        header_idx = raw_bytes.find(MAGIC + VERSION)
        if header_idx == -1:
            messagebox.showerror("Error", "No stego payload found.")
            return
        payload = raw_bytes[header_idx:]

        try:
            plaintext = try_decrypt_payload(payload, password)
            try: text = decompress_data(plaintext).decode('utf-8')
            except:
                try: text = plaintext.decode('utf-8')
                except UnicodeDecodeError: text = "<binary data — cannot decode as UTF-8.>"
            self.dec_output.delete('1.0', tk.END)
            self.dec_output.insert(tk.END, text)
            self.dec_status.set("Decoded successfully.")
            messagebox.showinfo("Success", "Payload decoded successfully.")
        except ValueError as e:
            messagebox.showerror("Error", str(e))
            self.dec_status.set("Error during decoding.")

if __name__ == "__main__":
    app = StegApp()
    app.mainloop()
