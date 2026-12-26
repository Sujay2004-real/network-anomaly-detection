# Network Traffic Anomaly Detection

A proof-of-concept intrusion detector. A Gaussian mixture model learns what normal network flows look like, and a Flask dashboard shows flows that differ from them. It can replay the CIC-IDS2017 dataset or sniff live traffic.

## How it works

1. `train.py` fits a scaler and a 24-component Gaussian mixture on 40,000 of Monday's flows, which contain no attacks. It uses 13 log-transformed flow features. The alert threshold comes from the remaining Monday flows: the least likely 2% count as anomalous.
2. `detect.py` scores flows from the dataset or a network interface.
3. For live traffic, batch-level rules in `capture/simulator.py` add port scan and flood alerts. Playback shows the model's own detections only.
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
python -m unittest discover -s tests -t .
```

Live sniffing needs [Npcap](https://npcap.com) on Windows, or root privileges on Linux. Only monitor networks you are authorized to monitor.

The dashboard has no login, so it listens on this computer only. Setting `FLASK_HOST=0.0.0.0` exposes it to your network.

## Results

The model was chosen using Tuesday and Wednesday. Thursday and Friday were only used for the final test. The figures cover the model alone, compared with the Isolation Forest used before.

| Unseen days (Thursday, Friday) | Isolation Forest | Gaussian mixture |
| --- | --- | --- |
| Recall | 0.067 | **0.854** |
| Precision | 0.380 | **0.690** |
| False positive rate | **0.037** | 0.128 |

| Validation days (Tuesday, Wednesday) | Isolation Forest | Gaussian mixture |
| --- | --- | --- |
| Recall | 0.320 | **0.615** |
| Precision | 0.773 | **0.810** |
| False positive rate | **0.029** | 0.044 |

| Attack | Flows | Caught |
| --- | --- | --- |
| Port scan | 158,930 | 99.92% |
| DDoS | 128,027 | 69.16% |
| DoS Hulk | 231,073 | 63.72% |
| FTP brute force | 7,938 | 81.12% |
| SSH brute force | 5,897 | 0.61% |
| DoS GoldenEye | 10,293 | 4.95% |
| Web brute force | 1,507 | 4.71% |

Run `python evaluate.py` for every attack type.

## Known limitations

- More false alarms than before. They are concentrated in the DDoS file (about 29% of benign flows) and the Infiltration file (about 24%), and stay between 2% and 5% in the other five. In the DDoS file, many flagged "benign" flows have the same 11.6 KB payload as the attacked site's replies, so they are probably attack traffic with a benign label. The Infiltration rise is not fully explained.
- SSH and web attacks, and DoS GoldenEye, are mostly missed. Their individual flows look like normal traffic.
- Recall is dominated by port scans and DDoS, which make up most attack flows.
- The model is trained on dataset flows. Live capture measures some features differently, and its accuracy has not been measured.

## License

[MIT](LICENSE)
