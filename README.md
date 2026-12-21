## Netsleuth
A command-line tool for summarising and analysing network traffic in PCAP files.

### Capabilities
- Summarise packet counts, protocols, IP addresses, ports, and packet sizes.
- Export packet details as CSV.
- Detect suspicious TCP flags, repeated connections, busy IPs, unusual packet sizes, and possible coordinated traffic.
- Inspect packet payloads and DNS queries, responses, resolvers, and possible fast-flux activity.
- Write analysis logs to `tmp/reports/`.

### Installing
Requires Python 3.14 or newer. Clone the repository and enter its directory:

```bash
git clone https://github.com/bmwenda/netsleuth.git
cd netsleuth
```

#### Using uv

Install [uv](https://docs.astral.sh/uv/), then sync the project environment:

```bash
uv sync
uv run netsleuth --help
```

#### Using pip

Create and activate a virtual environment, then install the project:

```bash
python3.14 -m venv .venv
source .venv/bin/activate
python -m pip install .
netsleuth --help
```

Examples with uv:

```bash
uv run netsleuth pcap summary capture.pcap
uv run netsleuth pcap details capture.pcap --output reports/details.csv
uv run netsleuth analyse dns flux capture.pcap
```

With pip, activate `.venv` first, then run:

```bash
netsleuth pcap summary capture.pcap
```

### Licence
MIT [License](./LICENSE).
