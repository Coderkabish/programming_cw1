# Image Steganography Tool

A robust, user-friendly desktop application built in Python that utilizes the **Least Significant Bit (LSB)** substitution algorithm to securely conceal secret text messages within standard digital image files (PNG/BMP). 

Developed as part of the ST5062CEM: Programming and Algorithm 2 coursework.

---

## 🌟 Features

- **Custom Bit-Level Structures**: Utilizes a fully bespoke `BitBuffer` data structure engineered from the ground up to handle bit-level string conversions without relying on simplistic built-in high-level language wrappers.
- **LSB Encoding & Decoding**: Injects and extracts secret text dynamically into the lowest-order RGB pixel channels of standardized, non-lossy digital images.
- **Relational History Tracking**: Includes a dual-persistence storage layer, actively logging all successful and failed encode/decode attempts locally to an integrated SQLite Database (`history.db`).
- **Interactive GUI**: Fully functional, aesthetically pleasing, form-based Tkinter layout logically separated into "Encode," "Decode," and "History" tabs.
- **Guaranteed Reliability**: Backend architectures strictly validated achieving 100% logic coverage through an integrated PyTest unit test suite.

---

## 📋 Prerequisites

Before installing the project, ensure you have the required base software installed on your machine:
- **Python 3.10** or higher
- **Git**

---

## 🚀 Setup and Installation

Follow these steps to set up the Steganography Tool environment locally.

1. **Clone the Repository**
   ```bash
   git clone <your-repository-url>
   cd SteganographyTool
   ```

2. **Create a Virtual Environment**
   It is recommended to run the project securely within a localized Sandbox.
   ```bash
   python3 -m venv venv
   source venv/bin/activate  # On Windows, use: venv\Scripts\activate
   ```

3. **Install Dependencies**
   Install the necessary third-party libraries (`Pillow` for image manipulation, `pytest` for testing).
   ```bash
   pip install -r requirements.txt
   ```

---

## 🕹 Usage Instructions

To launch the Steganography Graphical User Interface:
```bash
python main.py
```

### 1. Hiding a Message (Encoding)
- Click the **Encode Message** tab.
- Click `Browse` to select a carrier image (Ensure it is a `.png` or `.bmp` to avoid lossy compression disrupting the LSBs).
- Type your secret message cleanly into the dynamic text box area.
- Click `Embed Message & Save Image` to output your new stego-image.

### 2. Extracting a Message (Decoding)
- Click the **Decode Message** tab.
- Click `Browse` and select the encoded stego-image.
- Click `Extract Hidden Message`.
- The secret payload will instantly populate in the disabled readout text box.

### 3. Reviewing Logs
- Navigate cleanly to the **Operation History** tab.
- The real-time SQLite database poll will display a tabular breakdown mapping timestamps, operation logic (Encode/Decode), targeted files, and system execution status.

---

## 🧪 Running the Test Suite

The security architecture includes an automated unit-test suite validating the foundational data structures and exception barriers. To run the tests and generate a logic coverage report:

```bash
pytest tests/ -v
```

---

## ⚙️ Architecture and Coursework Specifics

1. **Algorithms & Limits**: This project directly fulfills the functional pedagogical requirement for employing algorithms utilizing the lowest levels of system execution metrics by mathematically shifting pixels sequentially exactly by magnitude `1`.
2. **Persistence Storage**: Operations strictly utilize both **File Persistence** (exporting `.png` binary chunks) and **Database Persistence** (utilizing Python's native `sqlite3` bridging API).
3. **Architecture Approach**: The code avoids high-level shortcuts actively, opting for purely user-defined classes encompassing the strict Bitwise parsing mechanisms necessary for foundational CS theory validation.
