# DNS Tunnelling Detection

**Spots data being smuggled out of a network inside ordinary-looking DNS
lookups, live, using a deep-learning model.**

Built for the UTS subject **Internetworking Project**.

![The web app scoring traffic minute by minute: the banner shows BENIGN for normal traffic, turns red with TUNNEL DETECTED when a dnscat2 tunnel starts, then returns to BENIGN](docs/demo.gif)

<sub>The web app's page showing the trained model's real verdicts. This is a
sped-up replay of recorded dataset traffic (normal browsing, then a dnscat2
tunnel, then normal again), not a live capture. The model was trained on these
recordings, so it shows how the app behaves, not how accurate it is; see
[Results](#results) for that.</sub>

## What is DNS tunnelling?

Every time a device opens a website it asks a DNS server to look up the name.
Networks almost always let these lookups through, even when other traffic is
blocked, and attackers take advantage of that. Tools such as **iodine** and
**dnscat2** chop data into pieces, encode each piece as a subdomain, and "look
up" the result. The query reaches a server the attacker controls, which decodes
it and hides its reply in the DNS answer.

The difference shows in the names being looked up. Both of these are from the
project's dataset:

```text
normal   www.autouncle.dk
tunnel   5a63032e680000000026633f44d85372386138ed37b0a41934d5f400a5fd.ed25dff97558e2fd658a0156d61cf0c99066b05061eb3492fe790692089d.4bfff7f966cb7c9ff4fcc78bcd.www.ggy666.tk
```

One odd name proves little, so this project looks at both the name itself and
how its domain behaves over a minute.

## What this project does

- **Watches live traffic** in a local web app that shows **BENIGN** or
  **TUNNEL DETECTED** for every minute, and names the domain responsible.
- **Scores saved captures** from the command line.
- **Includes a trained model**, so you can try it without training anything.
- **Includes the full research pipeline**: dataset processing, feature
  extraction, training, and evaluation on tunnel tools the model has never seen.

It detects and reports; it does not block traffic. The wider aim is a modular
framework that combines rule-based, machine-learning and deep-learning methods
into a risk score, later extended to other kinds of DNS attack.

## How it works

```mermaid
flowchart LR
    A["Network traffic"] -->|dumpcap| B["Packet capture"]
    B -->|Zeek in Docker| C["DNS log"]
    C --> D["28 features<br/>per query"]
    D --> E["BiLSTM +<br/>attention model"]
    E --> F["Average<br/>per domain"]
    F --> G{"0.5 or<br/>higher?"}
    G -->|yes| H["TUNNEL"]
    G -->|no| I["BENIGN"]
```

1. **Capture.** Wireshark's `dumpcap` records traffic in 30-second chunks.
2. **Parse.** [Zeek](https://zeek.org/) turns the packets into a structured
   DNS log.
3. **Describe.** Each query gets 28 features of three kinds:
   - *the name*: length, randomness (entropy), label structure, query type
   - *the response*: answer count, time to live, response code
   - *the domain over 60 seconds*: query count and rate, unique names, share of
     TXT/NULL queries, share of failed lookups
4. **Score.** The neural network gives each query a tunnel probability.
5. **Decide.** Probabilities are averaged per domain. An average of 0.5 or more
   is reported as a tunnel.

The model is trained on the public
[DNS-Tunnel-Datasets](https://github.com/ggyggy666/DNS-Tunnel-Datasets) corpus
([paper](https://ieeexplore.ieee.org/document/10636232)), called "GraphTunnel"
in this repo. It has 105 captures of normal traffic, wildcard DNS (legitimate
but tunnel-like) and tunnels made with several tools.

## Getting started

You need:

- **Python 3.13** (TensorFlow 2.21 doesn't support 3.14)
- **Wireshark**, for `dumpcap` and the Npcap capture driver
- **Docker Desktop**, running, because Zeek runs in a container

On Windows:

```text
git clone https://github.com/Ardo007/Internetworking-Project.git
cd Internetworking-Project
py install 3.13
py -V:3.13 -m venv .venv
.venv\Scripts\activate
python -m pip install -r webapp\requirements.txt
docker pull zeek/zeek:lts
```

Then start the web app:

```text
python webapp\app.py
```

Your browser opens at <http://127.0.0.1:8000/>. Choose your network interface
(e.g. "Wi-Fi") and press **Start**. The first verdict appears after about a
minute, then one arrives every minute. Only capture on networks you have
permission to monitor.

### Other ways to use it

| to... | do this | details |
|---|---|---|
| run live scoring from the command line | three scripts in three terminals | [`LIVE_SCORING.md`](LIVE_SCORING.md) |
| score a capture already run through Zeek | `python notebooks\score_capture.py <dns.log or Zeek folder>` | [`LIVE_SCORING.md`](LIVE_SCORING.md#after-a-live-session) |
| rebuild the dataset and retrain | download the corpus, run Zeek, train | [`DATA_PIPELINE.md`](DATA_PIPELINE.md), [`notebooks/README.md`](notebooks/README.md) |

## Results

Averaged over 5 independently trained models, on traffic held out of training:

| question | measure | result |
|---|---|---|
| Does it recognise the kinds of traffic it trained on? | test accuracy | 99.99% |
| Does it raise false alarms on normal traffic? | false positive rate | 0.00% |
| ...or on wildcard DNS? | false positive rate | 0.00% |
| Does it catch tunnel *tools* it has never seen? | recall | 99.18% |
| Does it catch a tunnel from an unseen platform (iodine on Android)? | recall | 99.60% |
| Does it catch a tunnel *family* it has never seen? | recall | **56.16%** |

*Recall* is the share of tunnel queries caught. These figures come from the
evaluation models (config B). The model included for live use has the same
settings but was trained on all 105 captures, so it can't be tested fairly on
this dataset. Full tables: [`results/zeek_run.md`](results/zeek_run.md).

### Known limitations

- **Unfamiliar tunnel families can slip through.** The last row averages five
  tests, each leaving one family out of training. dnscat2 and tuns were still
  caught (99% and 98%), iodine partly (42%), and dnspot and DNS-shell almost
  never (under 1%).
- **Reverse DNS lookups cause false alarms.** In live use on a home network,
  `*.in-addr.arpa` lookups are flagged as tunnels.

## Repository layout

```text
webapp/                local web app for live detection
notebooks/             feature extraction, splits, model notebook, experiment and scoring scripts
Ardashes_scripts/      Zeek processing of the corpus, live capture and live Zeek runner
models/zeek_bilstm/run4_default_50ep/final/
                       the included model: 5 trained networks, scaler, features.json
results/               metrics (zeek_run.md), per-run JSON results, figures, live scoring log
docs/                  the demo GIF
Data/                  corpus, Zeek logs and features (gitignored except splits.csv)
datas/                 live captures and their Zeek output (gitignored)
```

## Documentation

| document | covers |
|---|---|
| [`webapp/README.md`](webapp/README.md) | using the web app, its options and how it works |
| [`LIVE_SCORING.md`](LIVE_SCORING.md) | command-line live scoring and troubleshooting |
| [`DATA_PIPELINE.md`](DATA_PIPELINE.md) | corpus, Zeek, features, splits and training |
| [`notebooks/README.md`](notebooks/README.md) | the model and running experiments |
| [`results/zeek_run.md`](results/zeek_run.md) | every result and how it was produced |
