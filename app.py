from flask import Flask, render_template, request, redirect, url_for, session, jsonify
import numpy as np
import tensorflow as tf
from keras.preprocessing.sequence import pad_sequences
import joblib
import easyocr
from PIL import Image
import io
import os
import re
from urllib.parse import urlparse

# Library tambahan untuk membaca dokumen
from pypdf import PdfReader
import docx

app = Flask(__name__)

# PENTING: Secret key untuk mengaktifkan fitur session Flask
app.secret_key = 'phish_hunter_secret_key_mti_2026'

# =========================================================================
# CONFIGURATION & MODEL LOADING
# =========================================================================
print("Memuat Model LSTM dan Tokenizer...")
model = tf.keras.models.load_model('model_lstm_phishing.h5')
tokenizer = joblib.load('tokenizer_phishing.pkl')
max_len = 200

print("Memuat Engine OCR...")
reader = easyocr.Reader(['en', 'id'])

# Daftar 100+ Domain Whitelist (Sudah Diperbaiki dari Typo)
WHITELIST_DOMAIN = [
    'google.com', 'google.co.id', 'youtube.com', 'yahoo.com', 'bing.com', 'baidu.com',
    'facebook.com', 'instagram.com', 'twitter.com', 'x.com', 'linkedin.com', 'tiktok.com', 
    'whatsapp.com', 'telegram.org', 'pinterest.com', 'reddit.com', 'discord.com', 'threads.net',
    'gmail.com', 'drive.google.com', 'docs.google.com', 'sheets.google.com', 'mail.yahoo.com', 'outlook.com',
    'amazon.com', 'ebay.com', 'aliexpress.com', 'shopee.co.id', 'tokopedia.com', 
    'lazada.co.id', 'bukalapak.com', 'blibli.com', 'traveloka.com', 'tiket.com',
    'detik.com', 'kompas.com', 'tribunnews.com', 'liputan6.com', 'merdeka.com', 
    'okezone.com', 'sindonews.com', 'kumparan.com', 'idntimes.com', 'tempo.co', 
    'republika.co.id', 'jawapos.com', 'cnbcindonesia.com', 'tirto.id', 'viva.co.id',
    'netflix.com', 'googleusercontent.com', 'spotify.com', 'twitch.tv', 'disneyplus.com', 'hotstar.com', 
    'github.com', 'gitlab.com', 'stackoverflow.com', 'medium.com', 'wikipedia.org', 
    'microsoft.com', 'apple.com', 'adobe.com', 'canva.com', 'notion.so', 'figma.com',
    'go.id', 'ac.id', 'sch.id', 'or.id', 'mil.id',
    'indonesia.go.id', 'kemdikbud.go.id', 'kemenkes.go.id', 'kemenkeu.go.id', 'pajak.go.id',
    'bkn.go.id', 'bps.go.id', 'setneg.go.id', 'pln.co.id', 'pertamina.com', 'telkom.co.id',
    'ui.ac.id', 'itb.ac.id', 'ugm.ac.id', 'unair.ac.id', 'undip.ac.id', 'unpad.ac.id', 
    'ub.ac.id', 'its.ac.id', 'ipb.ac.id', 'binus.ac.id', 'telkomuniversity.ac.id',
    'bca.co.id', 'klikbca.com', 'bankmandiri.co.id', 'bni.co.id', 'bri.co.id', 
    'cimbniaga.co.id', 'permatabank.com', 'bi.go.id', 'ojk.go.id',
    'gopay.co.id', 'ovo.id', 'dana.id', 'linkaja.id', 'midtrans.com', 'xendit.co'
]

# =========================================================================
# EXPERT SYSTEM: LOGIKA PENJELASAN KARAKTERISTIK URL
# =========================================================================
def buat_penjelasan_url(url_teks, status_prediksi, dari_whitelist=False, forced_phishing=False):
    alasan = []
    url_bersih = url_teks.lower().strip()
    
    if dari_whitelist:
        alasan.append("Domain utama tautan ini terdaftar resmi dalam database Whitelist situs global/lokal terpercaya.")
        alasan.append("Struktur domain bersih dan tidak menunjukkan tanda-tanda manipulasi nama instansi.")
        return alasan

    # 1. Cek Protokol SSL
    if not url_bersih.startswith("https://"):
        alasan.append("Tautan tidak menggunakan enkripsi aman HTTPS (menggunakan HTTP biasa atau tanpa protokol), berisiko terjadi intersepsi data.")
    else:
        alasan.append("Tautan menggunakan protokol HTTPS, namun struktur nama domain/subdomain di dalamnya terindikasi manipulasi.")

    # 2. Cek Penggunaan Alamat IP murni
    ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    if re.search(ip_pattern, url_bersih):
        alasan.append("Menggunakan alamat IP murni (bukan nama domain teks resmi), ciri khas utama taktik phising untuk menyembunyikan identitas asli pemilik situs.")

    # 3. Cek Jumlah Simbol Titik (.) berlebih pada bagian domain utama
    try:
        url_format = url_bersih if url_bersih.startswith(('http://', 'https://')) else 'http://' + url_bersih
        domain_saja = urlparse(url_format).netloc
    except Exception:
        domain_saja = url_bersih

    if domain_saja.count('.') >= 4:
        alasan.append(f"Memiliki jumlah tanda titik berlebih pada nama domain ({domain_saja.count('.')} titik). Taktik ini sering dipakai untuk membuat subdomain palsu.")

    # 4. Cek Tanda Hubung Berlebih (-)
    if domain_saja.count('-') >= 2:
        alasan.append("Menggunakan tanda hubung (-) yang berulang, biasanya dipakai penipu untuk merekayasa nama domain agar mirip aslinya.")

    # 5. Cek Pemakaian Kata Kunci Menjebak & Nama Brand Terkenal
    kata_mencurigakan = ['login', 'verify', 'update', 'secure', 'banking', 'akun', 'hadiah', 'undian', 'verification', 'free', 'password', 'bca', 'klikbca', 'dana', 'shopee', 'tokopedia']
    ditemukan_kata = [kata for kata in kata_mencurigakan if kata in url_bersih]
    if ditemukan_kata:
        alasan.append(f"Mengandung kata kunci sensitif / rekayasa sosial penipuan brand:{', '.join(ditemukan_kata)}.")

    # 6. Cek Ekstensi File Berbahaya
    file_berbahaya = ['.jar', '.exe', '.bat', '.scr', '.zip', '.rar']
    ditemukan_file = [ext for ext in file_berbahaya if url_bersih.endswith(ext) or ext + "?" in url_bersih]
    if ditemukan_file:
        alasan.append(f"Tautan mengarah langsung ke unduhan file berbahaya berformat ({', '.join(ditemukan_file)}).")

    # 7. Penjelasan Sifat AI LSTM / Jaring Pengaman Hybrid (Logika Diperbaiki)
    if status_prediksi == "PHISHING / BERBAHAYA":
        if forced_phishing:
            alasan.append("Jaring Pengaman Hybrid System mengesampingkan vonis aman AI karena tautan memenuhi kriteria fatal rekayasa sosial / manipulasi teks.")
        else:
            alasan.append("Model Deep Learning LSTM mendeteksi kombinasi sekuensial karakter yang sangat mirip dengan rekam jejak aset visual/teks situs penipuan.")
    else:
        if not ditemukan_kata and domain_saja.count('.') < 4 and domain_saja.count('-') < 2 and not re.search(ip_pattern, url_bersih):
            alasan.append("Struktur panjang string, penempatan tanda baca, dan komposisi karakter dinilai wajar dan proporsional oleh model kecerdasan buatan LSTM.")

    return alasan

# =========================================================================
# HELPER FUNCTIONS (PREDICTION LOGIC)
# =========================================================================
def prediksi_url_lstm(url_teks):
    url_bersih = str(url_teks).strip().lower().replace(" ", "")
    
    url_format = url_bersih
    if not url_format.startswith('http://') and not url_format.startswith('https://'):
        url_format = 'http://' + url_format

    try:
        parsed_url = urlparse(url_format)
        domain_utama = parsed_url.netloc
        domain_utama_bersih = domain_utama.replace("www.", "")
    except Exception:
        domain_utama_bersih = url_bersih

    # Kasus 1: Whitelist (Mutlak Aman)
    if any(domain_utama_bersih == domain or domain_utama_bersih.endswith('.' + domain) for domain in WHITELIST_DOMAIN):
        hasil = "AMAN / LEGITIMAT"
        akurasi = 100.0
        alasan_list = buat_penjelasan_url(url_bersih, hasil, dari_whitelist=True)
        return hasil, akurasi, alasan_list

    # Kasus 2: Kalkulasi Model AI LSTM Model (Menggunakan panggilan langsung untuk optimasi web)
    sequences = tokenizer.texts_to_sequences([url_bersih])
    padded = pad_sequences(sequences, maxlen=max_len, padding='post', truncating='post')
    
    # Optimasi model.predict() -> model() agar mencegah memory leak di Flask
    probabilitas_tensor = model(padded, training=False)
    probabilitas = float(probabilitas_tensor.numpy()[0][0])
    
    if probabilitas >= 0.5:
        hasil = "PHISHING / BERBAHAYA"
        akurasi = round(probabilitas * 100, 2)
    else:
        hasil = "AMAN / LEGITIMAT"
        akurasi = round((1 - probabilitas) * 100, 2)
        
    # --- JARING PENGAMAN UTAMA (HYBRID INTELLIGENCE SYSTEM BOOSTING) ---
    alasan_list = buat_penjelasan_url(url_bersih, hasil, dari_whitelist=False)
    
    # Hitung jumlah anomali nyata dari sistem pakar
    jumlah_anomali_nyata = sum(1 for al in alasan_list if "terindikasi manipulasi" not in al and "wajar dan proporsional" not in al)

    # JIKA AI tertipu (Hasil = AMAN) TETAPI Aturan Sistem Pakar menemukan 2 atau lebih indikasi kuat
    if hasil == "AMAN / LEGITIMAT" and jumlah_anomali_nyata >= 2:
        hasil = "PHISHING / BERBAHAYA"
        akurasi = 88.75  
        # Ditambahkan flag forced_phishing=True agar teks penjelasan hybrid keluar dengan benar
        alasan_list = buat_penjelasan_url(url_bersih, hasil, dari_whitelist=False, forced_phishing=True)

    return hasil, akurasi, alasan_list

def ekstrak_teks_dari_file(file_obj, filename):
    ekstensi = filename.split('.')[-1].lower()
    teks_hasil = ""
    if ekstensi == 'txt':
        teks_hasil = file_obj.read().decode('utf-8')
    elif ekstensi == 'pdf':
        reader_pdf = PdfReader(file_obj)
        for page in reader_pdf.pages:
            teks_halaman = page.extract_text()
            if teks_halaman:
                teks_hasil += teks_halaman + "\n"
    elif ekstensi == 'docx':
        doc = docx.Document(file_obj)
        for para in doc.paragraphs:
            teks_hasil += para.text + "\n"
    return teks_hasil

# =========================================================================
# FLASK ROUTES (POST/REDIRECT/GET REGULATION)
# =========================================================================
@app.route('/', methods=['GET'])
def home():
    hasil = session.pop('hasil', None)
    akurasi = session.pop('akurasi', None)
    alasan = session.pop('alasan', None)
    input_teks = session.pop('input_teks', None)
    
    hasil_multi = session.pop('hasil_multi', None)
    is_multi = session.pop('is_multi', False)
    
    metode = session.pop('metode', None)
    error = session.pop('error', None)
    
    return render_template('index.html', 
                           hasil=hasil, 
                           akurasi=akurasi, 
                           alasan=alasan, 
                           input_teks=input_teks, 
                           hasil_multi=hasil_multi,
                           is_multi=is_multi,
                           metode=metode, 
                           error=error)

@app.route('/predict', methods=['POST'])
def predict():
    tipe_deteksi = request.form.get('type')
    pola_url = r'(https?://[^\s<>"]+|www\.[^\s<>"]+|[a-zA-Z0-9.-]+\.[a-zA-Z]{2,4}[^\s<>"]*)'
    
    if tipe_deteksi == 'text':
        url_input = request.form.get('url_text')
        if not url_input:
            session['error'] = "Masukkan URL terlebih dahulu!"
            return redirect(url_for('home'))
            
        hasil, akurasi, alasan = prediksi_url_lstm(url_input)
        
        session['hasil'] = hasil
        session['akurasi'] = akurasi
        session['alasan'] = alasan
        session['input_teks'] = url_input
        session['metode'] = "Teks URL"

    elif tipe_deteksi == 'ocr':
        file_gambar = request.files.get('url_image')
        if not file_gambar or file_gambar.filename == '':
            session['error'] = "Upload gambar/screenshot terlebih dahulu!"
            return redirect(url_for('home'))
            
        try:
            img_bytes = file_gambar.read()
            img = Image.open(io.BytesIO(img_bytes))
            
            hasil_ocr = reader.readtext(np.array(img), detail=0)
            
            list_hasil_multi = []
            daftar_url_unik = []
            
            for baris in hasil_ocr:
                teks_baris = baris.strip()
                teks_baris = re.sub(r'^[|\[\]lI\s]+(?=https?|www)', '', teks_baris)
                
                urls = re.findall(pola_url, teks_baris)
                for url_target in urls:
                    url_bersih = url_target.strip().replace(" ", "").strip('|[]')
                    
                    if url_bersih.startswith('I') and ('com' in url_bersih or 'org' in url_bersih or 'net' in url_bersih):
                        url_bersih = re.sub(r'^I(?=[a-zA-Z0-9])', '', url_bersih)

                    if len(url_bersih) > 4 and url_bersih not in daftar_url_unik:
                        daftar_url_unik.append(url_bersih)
            
            if not daftar_url_unik:
                session['error'] = "Gambar berhasil diproses, tetapi sistem tidak dapat mengenali struktur URL yang valid."
                return redirect(url_for('home'))
            
            for url_final in daftar_url_unik:
                hasil, akurasi, alasan = prediksi_url_lstm(url_final)
                list_hasil_multi.append({
                    'url': url_final,
                    'status': hasil,
                    'akurasi': akurasi,
                    'alasan': alasan
                })

            session['hasil_multi'] = list_hasil_multi
            session['metode'] = f"Scan Gambar (OCR) - File: {file_gambar.filename}"
            session['is_multi'] = True
                                        
        except Exception as e:
            session['error'] = f"Gagal memproses gambar OCR: {str(e)}"

    elif tipe_deteksi == 'document':
        file_dokumen = request.files.get('url_file')
        if not file_dokumen or file_dokumen.filename == '':
            session['error'] = "Pilih file dokumen terlebih dahulu!"
            return redirect(url_for('home'))
            
        nama_file = file_dokumen.filename
        ekstensi = nama_file.split('.')[-1].lower()
        
        if ekstensi not in ['txt', 'pdf', 'docx']:
            session['error'] = "Format file tidak didukung! Hanya .txt, .pdf, atau .docx"
            return redirect(url_for('home'))
            
        try:
            isi_teks = ekstrak_teks_dari_file(file_dokumen, nama_file)
            daftar_url_ditemukan = re.findall(pola_url, isi_teks)
            
            if not daftar_url_ditemukan:
                session['error'] = "Dokumen berhasil dibaca, tetapi tidak ditemukan link URL di dalamnya."
                return redirect(url_for('home'))
            
            daftar_url_unik = list(set([url.strip() for url in daftar_url_ditemukan]))
            
            list_hasil_multi = []
            for url_target in daftar_url_unik:
                hasil, akurasi, alasan = prediksi_url_lstm(url_target)
                list_hasil_multi.append({
                    'url': url_target,
                    'status': hasil,
                    'akurasi': akurasi,
                    'alasan': alasan
                })
            
            session['hasil_multi'] = list_hasil_multi
            session['metode'] = f"Scan Dokumen ({ekstensi.upper()}) - File: {nama_file}"
            session['is_multi'] = True
                                        
        except Exception as e:
            session['error'] = f"Gagal membaca file dokumen: {str(e)}"

    return redirect(url_for('home'))


# =========================================================================
# CHROME EXTENSION API ENDPOINT (Menerima request JSON dari Extension)
# =========================================================================
@app.route('/api/predict', methods=['POST'])
def api_predict():
    data = request.get_json()
    if not data or 'url' not in data:
        return jsonify({'status': 'error', 'message': 'Data URL tidak ditemukan di dalam request body.'}), 400
        
    url_input = data['url']
    
    try:
        # Memanggil fungsi inti prediksi berbasis LSTM & Expert System bawaan Anda
        hasil, akurasi, alasan = prediksi_url_lstm(url_input)
        
        return jsonify({
            'status': 'success',
            'url': url_input,
            'prediksi': hasil,
            'akurasi': akurasi,
            'alasan': alasan
        })
    except Exception as e:
        return jsonify({'status': 'error', 'message': f'Gagal memproses model AI: {str(e)}'}), 500


if __name__ == '__main__':
    app.run(debug=True)