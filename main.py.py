import os
from flask import Flask, render_template_string, send_file
from tkinter import Tk, filedialog
import pyshark
import matplotlib.pyplot as plt
from io import BytesIO
import base64
import webbrowser
from fpdf import FPDF
import threading
from collections import Counter, defaultdict

# -------------------------
# Step 1: File Selection
# -------------------------
Tk().withdraw()
file_paths = filedialog.askopenfilenames(title="Select PCAP files", filetypes=[("PCAP files","*.pcap")])
if not file_paths:
    print("No files selected. Exiting...")
    exit()

# -------------------------
# Step 2: Analyze PCAP Files
# -------------------------
captures = []

for path in file_paths:
    with pyshark.FileCapture(path, keep_packets=True) as cap:
        packet_sizes, packet_times = [], []
        protocols = []
        ip_bytes = defaultdict(int)

        for pkt in cap:
            try:
                packet_sizes.append(int(pkt.length))
                packet_times.append(float(pkt.sniff_timestamp))
                protocols.append(pkt.highest_layer)
                if hasattr(pkt, 'ip'):
                    ip_bytes[pkt.ip.src] += int(pkt.length)
                    ip_bytes[pkt.ip.dst] += int(pkt.length)
            except:
                continue

        # Metrics
        throughput = sum(packet_sizes)/(packet_times[-1]-packet_times[0]) if packet_times else 0
        rtt, packet_loss = 0, 0  # can enhance with TCP analysis
        throughput, rtt, packet_loss = round(throughput,2), round(rtt,2), round(packet_loss,2)

        # -------------------------
        # Step 2a: Packet Size Trend Graph
        # -------------------------
        plt.figure()
        plt.plot(packet_times, packet_sizes)
        plt.title("Packet Sizes Over Time")
        plt.xlabel("Time (s)")
        plt.ylabel("Packet Size (Bytes)")
        buf = BytesIO()
        plt.savefig(buf, format='png')
        plt.close()
        buf.seek(0)
        trend_img = base64.b64encode(buf.getvalue()).decode()

        # -------------------------
        # Step 2b: Packet Size Histogram
        # -------------------------
        plt.figure()
        plt.hist(packet_sizes, bins=50, color='skyblue')
        plt.title("Packet Size Distribution")
        plt.xlabel("Packet Size (Bytes)")
        plt.ylabel("Count")
        buf = BytesIO()
        plt.savefig(buf, format='png')
        plt.close()
        buf.seek(0)
        hist_img = base64.b64encode(buf.getvalue()).decode()

        # -------------------------
        # Step 2c: Protocol Distribution Pie Chart
        # -------------------------
        proto_count = Counter(protocols)
        plt.figure()
        plt.pie(proto_count.values(), labels=proto_count.keys(), autopct='%1.1f%%')
        plt.title("Protocol Distribution")
        buf = BytesIO()
        plt.savefig(buf, format='png')
        plt.close()
        buf.seek(0)
        proto_img = base64.b64encode(buf.getvalue()).decode()

        # -------------------------
        # Step 2d: Top Talkers Bar Chart
        # -------------------------
        top_talkers = dict(sorted(ip_bytes.items(), key=lambda x: x[1], reverse=True)[:5])
        plt.figure()
        plt.bar(top_talkers.keys(), top_talkers.values(), color='orange')
        plt.title("Top Talkers (by bytes)")
        plt.xlabel("IP Address")
        plt.ylabel("Bytes Sent/Received")
        buf = BytesIO()
        plt.savefig(buf, format='png')
        plt.close()
        buf.seek(0)
        talkers_img = base64.b64encode(buf.getvalue()).decode()

        # Save capture info
        captures.append({
            'name': os.path.basename(path),
            'throughput': throughput,
            'rtt': rtt,
            'loss': packet_loss,
            'trend_img': trend_img,
            'hist_img': hist_img,
            'proto_img': proto_img,
            'talkers_img': talkers_img
        })

# -------------------------
# Step 3: Flask App
# -------------------------
app = Flask(__name__)

HTML_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
<title>Network Analyzer</title>
</head>
<body>
<h1>Network Performance Report</h1>
{% for cap in captures %}
<hr>
<h2>{{cap.name}}</h2>
<p><b>Throughput:</b> {{cap.throughput}} B/s</p>
<p><b>Average RTT:</b> {{cap.rtt}} ms</p>
<p><b>Packet Loss:</b> {{cap.loss}} %</p>

<h3>Packet Size Trend</h3>
<img src="data:image/png;base64,{{cap.trend_img}}" width="800">

<h3>Packet Size Histogram</h3>
<img src="data:image/png;base64,{{cap.hist_img}}" width="600">

<h3>Protocol Distribution</h3>
<img src="data:image/png;base64,{{cap.proto_img}}" width="600">

<h3>Top Talkers</h3>
<img src="data:image/png;base64,{{cap.talkers_img}}" width="600">
{% endfor %}

<br><a href="/download_pdf">Download PDF Report</a>
</body>
</html>
"""

@app.route('/')
def index():
    return render_template_string(HTML_TEMPLATE, captures=captures)

@app.route('/download_pdf')
def download_pdf():
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    for cap in captures:
        pdf.add_page()
        pdf.set_font("Arial", 'B', 16)
        pdf.cell(0,10,f"Network Report: {cap['name']}", ln=True, align="C")
        pdf.set_font("Arial", '', 12)
        pdf.ln(5)
        pdf.cell(0,8,f"Throughput: {cap['throughput']} B/s", ln=True)
        pdf.cell(0,8,f"Average RTT: {cap['rtt']} ms", ln=True)
        pdf.cell(0,8,f"Packet Loss: {cap['loss']} %", ln=True)
        pdf.ln(5)
        # Insert images
        for img_key in ['trend_img','hist_img','proto_img','talkers_img']:
            img_data = base64.b64decode(cap[img_key])
            img_file = f"temp_{img_key}.png"
            with open(img_file, "wb") as f:
                f.write(img_data)
            pdf.image(img_file, w=180)
            os.remove(img_file)
    pdf_file = "network_report.pdf"
    pdf.output(pdf_file)
    return send_file(pdf_file, as_attachment=True)

# -------------------------
# Step 4: Open Browser Automatically
# -------------------------
def open_browser():
    webbrowser.open("http://127.0.0.1:5000")

if __name__ == '__main__':
    threading.Timer(1, open_browser).start()
    app.run()


 