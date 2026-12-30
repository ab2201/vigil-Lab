# Trying a 30B model on VIGIL-HOST

Goal: run Meta's Muse Glimmer 1.5 (`muse-glimmer` on Ollama) on VIGIL-HOST, score it against `qwen2.5:7b` with the eval harness, and only then point Vigil's triage and investigation at it.

Placeholders: `VIGIL-HOST` runs Vigil and Wazuh in WSL2 Ubuntu-24.04 (32 GB RAM, a GPU with about 6 GB), `MODEL-HOST` is the machine running the current 7B. Keep real names out of committed files.

## What the model is (checked 2026-12-20)

| | |
| --- | --- |
| Ollama tag | `muse-glimmer:latest` (also `30b-mlx` for Apple Silicon) |
| Download | 18 GB: 17 GB of Q4_K_M weights plus a 1.4 GB vision projector |
| Parameters | about 28B, **dense** (every weight is read for every token; not mixture-of-experts) |
| Context | 128K tokens |
| Capabilities | tools, thinking (reasoning level low to xhigh), vision |
| License | Apache 2.0 |

Sources: [Ollama library page](https://ollama.com/library/muse-glimmer:latest), [Ollama announcement](https://ollama.com/blog/muse-glimmer), [GGUF model card](https://huggingface.co/unsloth/Muse-Glimmer-30B-GGUF).

**Expect it to be slower than the 7B, not faster.** With about 6 GB of GPU memory, roughly a quarter of the layers fit on the GPU and the rest run on the CPU. A dense model on the CPU is limited by memory bandwidth: about 12 GB of weights read per token on dual-channel memory gives a few tokens per second, so a triage answer that took about 9 s on the 7B is likely to take one to three minutes. The point of this run is to measure whether its accuracy is worth that. If speed is what you need, add `qwen3:30b` (19 GB, mixture-of-experts with about 3B parameters active per token) to the same comparison: it is a similar size on disk but reads about a tenth of the weights per token.

## 1. Give WSL enough memory

WSL2 gets half the machine's RAM by default (16 GB here), which cannot hold an 18 GB model beside Wazuh and Vigil. In Windows, edit `%UserProfile%\.wslconfig` and add `memory` under the existing `[wsl2]` section:

```ini
[wsl2]
memory=26GB
```

Then `wsl --shutdown` from PowerShell, reopen Ubuntu-24.04, and check with `free -g` (total about 25). Windows keeps about 6 GB.

## 2. Install Ollama inside WSL

Run the model in WSL rather than in the Windows Ollama app: Vigil's containers reach WSL on the Docker bridge (`172.17.0.1`, the same way they reach Wazuh), and cannot reach a Windows loopback listener.

1. Quit the Windows Ollama app (tray icon, Quit) and turn off its start-up entry (Task Manager, Startup apps), so the two do not fight over the GPU.
2. In Ubuntu, check the GPU is visible: `nvidia-smi`. If it is not, update the NVIDIA driver on Windows; nothing is installed inside WSL for this.
3. Install and configure:

```bash
curl -fsSL https://ollama.com/install.sh | sh
sudo systemctl edit ollama
```

In the editor, add:

```ini
[Unit]
After=docker.service
Requires=docker.service

[Service]
# Only WSL and its containers can reach it. Never 0.0.0.0: Ollama has no
# authentication, and mirrored networking would put it on your LAN.
Environment="OLLAMA_HOST=172.17.0.1:11434"
# One request at a time, kept loaded, with a bounded context (the KV cache
# for 128K would not fit).
Environment="OLLAMA_NUM_PARALLEL=1"
Environment="OLLAMA_KEEP_ALIVE=-1"
Environment="OLLAMA_CONTEXT_LENGTH=16384"
Environment="OLLAMA_FLASH_ATTENTION=1"
Environment="OLLAMA_KV_CACHE_TYPE=q8_0"
```

```bash
sudo systemctl daemon-reload && sudo systemctl restart ollama
export OLLAMA_HOST=172.17.0.1:11434      # for the ollama CLI in this shell
ollama pull muse-glimmer                  # 18 GB
ollama pull qwen3:30b                     # optional, the fast comparison
ollama run muse-glimmer --verbose "Reply with one word: ready"
ollama ps                                 # shows the CPU/GPU split
```

Note the `eval rate` from `--verbose` (tokens per second) and the split from `ollama ps`. Under about 5 tokens per second, live triage will fall further behind than it is now.

## 3. Compare it with the 7B

In `lab/eval/providers.json` (git-ignored), add the `ollama-vigil-host` entry from `providers.example.json`. It sets `"think": false`, because Vigil's triage calls Ollama with reasoning off, and a 900 s timeout per call. Then, from `lab/eval`:

```bash
# Same golden set, same sample count for every model. --samples 2 (three calls per alert) keeps the
# 30B run to one to two hours on the 22-alert starter set; use your own set when you have it.
python3 -m vigil_eval run --golden golden/starter.jsonl --providers providers.json \
  --provider ollama-mac --model qwen2.5:7b --samples 2 --out runs/7b --report
python3 -m vigil_eval run --golden golden/starter.jsonl --providers providers.json \
  --provider ollama-vigil-host --model muse-glimmer:latest --samples 2 --out runs/glimmer --report
python3 -m vigil_eval run --golden golden/starter.jsonl --providers providers.json \
  --provider ollama-vigil-host --model qwen3:30b --samples 2 --out runs/qwen3-30b --report

# Pass or fail each candidate with the 7B as the baseline
python3 -m vigil_eval gate runs/glimmer --gate gate.json --baseline runs/7b/metrics.json
python3 -m vigil_eval gate runs/qwen3-30b --gate gate.json --baseline runs/7b/metrics.json
```

Compare in each `report.md`: disposition recall (missed attacks), the weighted cost, MITRE and severity accuracy, the injection cases, latency p50/p95, and the calibration error. A model is worth switching to only if it beats the 7B on accuracy and its p95 latency still fits your alert rate (alerts per hour times p95 seconds must stay well under 3,600).

Run the 7B while VIGIL-HOST is otherwise quiet too, so the 30B's latency is not inflated by the Wazuh indexer competing for memory.

## 4. Point Vigil at it (only if it wins)

1. `~/vigil-lab/.env`:

```bash
OLLAMA_URL="http://172.17.0.1:11434"
LLM_MAX_CONCURRENT=1          # match OLLAMA_NUM_PARALLEL; queued calls count against the timeout
LLM_JOB_TIMEOUT=600           # the 180 s default is too short for a 30B on CPU
AGENT_MAX_OUTPUT_TOKENS=16000 # room if the investigation agent's calls think
```

2. Restart Vigil: `systemctl --user restart vigil` if the `vigil` service is installed (it starts Vigil with the distro, and a second start by hand can collide with it), otherwise `./shutdown_all.sh && ./start.sh -d`.
3. **Settings → AI models → Providers & Keys → Ollama**: set the base URL to `http://172.17.0.1:11434`. The URL is also stored per provider, so `.env` alone does not move an existing provider.
4. Tick the new model in the Bifrost allow-list, then assign it to triage and to the investigation agent in **Settings → AI models**.
5. Watch a few triage runs and the agent ledger. To roll back, set the URL and model back to `MODEL-HOST` and `qwen2.5:7b`; the 7B stays installed there.

Two cautions. Vigil's triage sends reasoning off to Ollama, but the investigation agent does not set it, so a reasoning model may spend its output budget thinking there; check the failed runs in the ledger for an empty answer with a "length" finish. And while the 30B is loaded it holds most of the machine's memory, so watch the Wazuh indexer for restarts.
