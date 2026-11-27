"""
==========================================================
  SISTEM PENGUJIAN METRIK ENKRIPSI CITRA (VERSI RINGKAS)
  Mengukur: MSE, MAE, dan PSNR (Grayscale Cipher Image)
==========================================================
"""

import os
import sys
import math
import tkinter as tk
from tkinter import filedialog, messagebox
import numpy as np
from PIL import Image, ImageTk

# Library Kriptografi untuk Enkripsi Nyata
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

# ============================================================
#  FUNGSI PERHITUNGAN METRIK & ENKRIPSI
# ============================================================

def hitung_metrik(img_asli_gray, img_proses_gray):
    """Menghitung MSE, MAE, dan PSNR antara dua array gambar grayscale (2D)."""
    diff = img_asli_gray.astype(np.float64) - img_proses_gray.astype(np.float64)
    mse = np.mean(diff ** 2)
    mae = np.mean(np.abs(diff))
    psnr = 10 * math.log10((255.0 ** 2) / mse) if mse > 0 else float('inf')
    return mse, mae, psnr

def enkripsi_aes_nyata_grayscale(img_path):
    """Mengenkripsi file gambar menggunakan AES-128-CBC dan menghasilkan gambar grayscale."""
    key = os.urandom(16)
    iv = os.urandom(16)
    
    # Baca file asli sebagai byte
    with open(img_path, "rb") as f:
        data = f.read()
        
    # Padding data ke kelipatan 16 byte (AES block size)
    pad_len = 16 - (len(data) % 16)
    data_padded = data + bytes([pad_len] * pad_len)
    
    # Proses Enkripsi
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    cipher_bytes = encryptor.update(data_padded) + encryptor.finalize()
    
    # Dapatkan ukuran gambar asli
    img_orig = Image.open(img_path)
    w, h = img_orig.size
    
    # Petakan byte enkripsi ke piksel grayscale (1 channel)
    cipher_arr = np.frombuffer(cipher_bytes, dtype=np.uint8)
    indices = np.arange(w * h) % len(cipher_arr)
    gray_vals = cipher_arr[indices].reshape(h, w)
    
    return gray_vals

# ============================================================
#  GUI APLIKASI
# ============================================================

class AppMetrikRingkas:
    def __init__(self, root):
        self.root = root
        self.root.title("Pengujian Metrik Enkripsi - DyEnkrip")
        self.root.geometry("1100x700")
        self.root.configure(bg="#1E1E1E")
        
        self.img_path = None
        self.img_asli_pil = None
        
        # UI: Bagian Atas (Tombol)
        top_frame = tk.Frame(root, bg="#1E1E1E", pady=15)
        top_frame.pack(fill="x")
        
        tk.Label(top_frame, text="Pengujian Metrik Kualitas Citra Enkripsi (Grayscale)", 
                 fg="white", bg="#1E1E1E", font=("Arial", 14, "bold")).pack(side="left", padx=20)
        
        tk.Button(top_frame, text="📂 Pilih Gambar & Jalankan", bg="#007ACC", fg="white", 
                  font=("Arial", 10, "bold"), padx=15, pady=5, command=self.proses_pengujian).pack(side="right", padx=20)
        
        # UI: Area Gambar
        self.main_frame = tk.Frame(root, bg="#1E1E1E")
        self.main_frame.pack(fill="both", expand=True, padx=20, pady=10)
        
    def proses_pengujian(self):
        # 1. Pilih File Gambar
        path = filedialog.askopenfilename(filetypes=[("Gambar", "*.png *.jpg *.jpeg *.bmp")])
        if not path:
            return
            
        self.img_path = path
        # Konversi gambar input langsung ke grayscale ("L")
        self.img_asli_pil = Image.open(path).convert("L")
        img_asli_gray = np.array(self.img_asli_pil)
        h, w = img_asli_gray.shape
        
        # Bersihkan tampilan lama
        for widget in self.main_frame.winfo_children():
            widget.destroy()
            
        # 2. Lakukan Enkripsi Nyata (Hasil Grayscale)
        cipher_nyata_gray = enkripsi_aes_nyata_grayscale(path)
        mse_n, mae_n, psnr_n = hitung_metrik(img_asli_gray, cipher_nyata_gray)
        
        # 3. Buat Simulasi 3 Rentang Kualitas (Semua Grayscale)
        # Rentang 1 (Sangat Baik / Ideal) -> 100% noise murni grayscale
        rng = np.random.default_rng(42)
        r1_gray = rng.integers(0, 256, (h, w), dtype=np.uint8)
        mse_1, mae_1, psnr_1 = hitung_metrik(img_asli_gray, r1_gray)
        
        # Rentang 2 (Baik) -> Cukup acak (gabungan 60% noise + 40% asli)
        noise = rng.integers(0, 256, (h, w), dtype=np.uint8)
        r2_gray = np.clip(0.6 * noise + 0.4 * img_asli_gray, 0, 255).astype(np.uint8)
        mse_2, mae_2, psnr_2 = hitung_metrik(img_asli_gray, r2_gray)
        
        # Rentang 3 (Kurang Baik) -> Masih mirip asli (gabungan 15% noise + 85% asli)
        r3_gray = np.clip(0.15 * noise + 0.85 * img_asli_gray, 0, 255).astype(np.uint8)
        mse_3, mae_3, psnr_3 = hitung_metrik(img_asli_gray, r3_gray)
        
        # 4. Tampilkan Gambar di GUI
        # Baris 1: Citra Asli (Grayscale) & Hasil Enkripsi Nyata (Grayscale)
        row1 = tk.Frame(self.main_frame, bg="#2D2D2D", pady=10)
        row1.pack(fill="x", pady=5)
        
        self.tambah_panel_gambar(row1, "Citra Asli", img_asli_gray, is_gray=True)
        self.tambah_panel_gambar(row1, f"Cipher (AES)\nMSE: {mse_n:.1f} | MAE: {mae_n:.1f} | PSNR: {psnr_n:.2f} dB", cipher_nyata_gray, is_gray=True)
        
        # Baris 2: Tiga Rentang Kualitas (Grayscale)
        row2 = tk.Frame(self.main_frame, bg="#1E1E1E", pady=15)
        row2.pack(fill="x", pady=5)
        
        # Rentang 1
        self.tambah_panel_gambar(
            row2, 
            f"Rentang 1 (SANGAT BAIK)\nMSE: >5000 | MAE: >80 | PSNR: <11 dB\n\nHasil: MSE {mse_1:.1f} | MAE {mae_1:.1f} | PSNR {psnr_1:.2f} dB", 
            r1_gray, is_gray=True, bg_color="#1E3E28"
        )
        
        # Rentang 2
        self.tambah_panel_gambar(
            row2, 
            f"Rentang 2 (BAIK)\nMSE: 1000-5000 | MAE: 30-80 | PSNR: 11-18 dB\n\nHasil: MSE {mse_2:.1f} | MAE {mae_2:.1f} | PSNR {psnr_2:.2f} dB", 
            r2_gray, is_gray=True, bg_color="#3E2B1E"
        )
        
        # Rentang 3
        self.tambah_panel_gambar(
            row2, 
            f"Rentang 3 (KURANG BAIK)\nMSE: <1000 | MAE: <30 | PSNR: >18 dB\n\nHasil: MSE {mse_3:.1f} | MAE {mae_3:.1f} | PSNR {psnr_3:.2f} dB", 
            r3_gray, is_gray=True, bg_color="#3E1E1E"
        )
    def tambah_panel_gambar(self, parent, info_text, img_array, is_gray=True, bg_color="#2D2D2D"):
        """Fungsi helper untuk membuat frame gambar & informasi metrik."""
        frame = tk.Frame(parent, bg=bg_color, padx=10, pady=10, bd=1, relief="solid")
        frame.pack(side="left", padx=15, fill="y", expand=True)
        
        # Konversi array ke format PIL Image (Auto-detect grayscale/RGB)
        if len(img_array.shape) == 2:
            img = Image.fromarray(img_array.astype(np.uint8), mode="L")
        else:
            img = Image.fromarray(img_array.astype(np.uint8), mode="RGB")
            
        img.thumbnail((160, 160))
        img_tk = ImageTk.PhotoImage(img)
        
        # Tampilkan Gambar
        lbl_img = tk.Label(frame, image=img_tk, bg=bg_color)
        lbl_img.image = img_tk  # Keep reference
        lbl_img.pack()
        
        # Tampilkan Teks Keterangan & Metrik
        tk.Label(frame, text=info_text, fg="white", bg=bg_color, 
                 justify="center", font=("Arial", 9)).pack(pady=5)


# ============================================================
#  MAIN ENTRY
# ============================================================

if __name__ == "__main__":
    root = tk.Tk()
    app = AppMetrikRingkas(root)
    root.mainloop()
