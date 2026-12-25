# Network Traffic Anomaly Detection

A proof-of-concept intrusion detector. An Isolation Forest learns what normal network flows look like, and a Flask dashboard shows flows that differ from them. It can replay the CIC-IDS2017 dataset or sniff live traffic.

## How it works

1. `train.py` fits a scaler and an Isolation Forest on Monday's traffic, which contains no attacks. It uses 13 flow features, log-transformed and scaled.
2. `detect.py` scores flows from the dataset or a network interface.
3. Batch-level rules in `capture/simulator.py` add port scan and flood alerts, because single flows from these attacks often look normal.
4. `app.py` serves the dashboard and starts or stops `detect.py`.

## Setup

Requires Python 3.11 or later.

```bash
git clone https://github.com/Sujay2004-real/network-anomaly-detection.git
cd network-anomaly-detection
pip install -r requirements.txt
```

Download the [CIC-IDS2017 CSV files](https://www.kaggle.com/datasets/chethuhn/network-intrusion-dataset) and put them in `data/cicids2017/`. To keep them elsewhere, set `CICIDS_DIR`:

```powershell
$env:CICIDS_DIR = "D:\datasets\cicids2017"
```

```bash
export CICIDS_DIR=/path/to/cicids2017
```

## Run

```bash
python train.py      # train and save the model
python evaluate.py   # measure it on labelled attack traffic
python app.py        # dashboard at http://127.0.0.1:8501
```

Live sniffing needs [Npcap](https://npcap.com) on Windows, or root privileges on Linux. Only monitor networks you are authorized to monitor.

The dashboard has no login, so it listens on this computer only. Setting `FLASK_HOST=0.0.0.0` exposes it to your network.

## Results

The model was trained on all 529,918 Monday flows and tested on the other seven CSV files. These figures are for the model alone, without the batch-level rules.

| Metric | Value |
| --- | --- |
| Precision | 0.649 |
| Recall | 0.188 |
| False positive rate | 0.033 |

| Traffic | Flows | Flagged |
| --- | --- | --- |
| Benign | 1,743,179 | 3.26% |
| DoS Hulk | 231,073 | 34.92% |
| Port scan | 158,930 | 0.88% |
| DDoS | 128,027 | 14.04% |
| DoS Slowhttptest | 5,499 | 61.70% |
| DoS slowloris | 5,796 | 22.45% |

Run `python evaluate.py` for every attack type.

## Known limitations

- The model misses most attacks. Port scan flows, scored one at a time, look almost the same as normal traffic.
- In dataset playback, the port scan rule can flag every batch, including normal traffic. Playback picks unrelated flows at random, so a batch has many different ports. Playback alerts are therefore not evidence of accuracy.

## License

[MIT](LICENSE)
