# AI-Powered Intrusion Detection System

An AI-driven continuous network packet monitoring and intrusion detection system. It employs Machine Learning to analyze network flow features in real-time and detects several types of cyber attacks, raising alerts instantly.

## Project Structure
```
ai_intrusion_detection/
│
├── data/               # Datasets and training data
├── models/             # Saved ML models, encoders, and scalers
├── logs/               # Alert logs and stats history for the dashboard
├── notebooks/          # Exploratory Data Analysis (EDA) Jupyter Notebooks
├── src/                # Python source modules
│   ├── data_collection.py              # Packet capturing (Scapy)
│   ├── dataset_processing.py           # Preprocessing (cleaning, scaling, encoding)
│   ├── train_model.py                  # Trains RF, DT, SVM, and Neural Networks
│   ├── intrusion_detection_engine.py   # Main engine (real-time prediciton)
│   ├── alert_system.py                 # Handles writing alerts to logs
│   └── dashboard.py                    # Streamlit real-time UI
└── requirements.txt    # Required python packages
```

## Setup Instructions

### 1. Install Dependencies
Open your Command Prompt or Terminal, navigate to the project directory, and run:
```bash
pip install -r requirements.txt
```
> **Windows Note:** For Scapy to successfully capture packets on Windows, it requires a packet-capture driver. You **must** install [Npcap](https://npcap.com/) (recommended) if you run into sniffing errors. Ensure "Install with WinPcap API compatible mode" is checked during installation.

### 2. Train the Machine Learning Models
The system needs a trained model in order to detect threats. A dummy dataset simulating network flow (similar to NSL-KDD or CICIDS2017 flow data) is generated dynamically if one isn't present.
```bash
python src/train_model.py
```
This script tests models like Random Forest, Decision Tree, SVM, and Neural Network, picks the best performer scoring highest on F1, and saves it to the `models/` directory.

### 3. Start the Live Intrusion Detection Engine
This script sniffs network traffic and runs it against our Machine Learning model in real-time to locate malicious anomalies.
_Note: Because of packet capturing, you may need to run this command as an Administrator._
```bash
python src/intrusion_detection_engine.py
```

### 4. Launch the Live Dashboard (Optional but Recommended)
Open a **new terminal window** in the same directory and start the Streamlit web app:
```bash
streamlit run src/dashboard.py
```
This will open a live interactive web dashboard in your browser (`http://localhost:8501`), highlighting tracked packets and detailed breakdowns of threats.

## Dataset Information
The system natively supports structured public datasets like the well-known **NSL-KDD** and **CICIDS2017**. Instead of forcing you to download gigabytes of data, the system includes a robust dummy dataset generator located in `src/dataset_processing.py` to allow the project to build and execute smoothly right out of the box.

Categories of traffic captured:
- **Normal**: Safe background web traffic
- **DoS**: Denial-of-Service attacks
- **Probe**: Reconnaissance and surveying attacks
- **R2L**: Unauthorized access from a remote machine 
- **U2R**: Unauthorized access to local superuser privileges
