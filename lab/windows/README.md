# Start the lab on Windows

`Start-Lab.ps1` brings the Vigil Lab up on the Windows host in one go and prints a status table:

1. Starts the WSL distro and keeps it running in the background (WSL stops idle distros).
2. Makes sure Docker answers inside WSL. The lab uses Docker Engine installed in the distro, not Docker Desktop, so it starts that engine; Docker Desktop is tried only when the distro has no `dockerd`.
3. Stops the retired stack (Shuffle and its swarm services, DFIR-IRIS, Tenzir) and turns off their autostart, because they compete with Wazuh for WSL memory. Nothing is deleted; `docker compose up -d` in their folders brings them back. `-KeepRetired` leaves them alone.
4. Wazuh: `docker compose up -d` in `~/wazuh-docker/single-node`, then checks the indexer's cluster health (green or yellow), that every manager daemon runs (it runs `wazuh-control start` when stale PID files left them down after an unclean stop), the manager API (55000) and dashboard (443), and that no Wazuh container is restarting 20 s later. Cluster health needs an indexer login in `LAB_INDEXER_USER` and `LAB_INDEXER_PASSWORD`; without them the indexer only gets a port check and a WARN.
5. Ollama: checks `<OllamaUrl>/api/version` if you pass `-OllamaUrl`.
6. Vigil: `./start.sh -d` in `~/vigil-lab` (API, console and SOC daemon), then waits for ports 6987 and 6988.

The table ends with the memory WSL has left. A transcript of every run goes to `%LOCALAPPDATA%\VigilLab\logs`.

## Get it onto the PC

```powershell
mkdir $HOME\VigilLab -Force | Out-Null
iwr https://raw.githubusercontent.com/ab2201/vigil-lab/main/lab/windows/Start-Lab.ps1 -OutFile $HOME\VigilLab\Start-Lab.ps1
iwr https://raw.githubusercontent.com/ab2201/vigil-lab/main/lab/windows/Start-Lab.cmd -OutFile $HOME\VigilLab\Start-Lab.cmd
```

## Run it

```powershell
powershell -ExecutionPolicy Bypass -File $HOME\VigilLab\Start-Lab.ps1
```

or double-click `Start-Lab.cmd`.

| Option | What it does |
| --- | --- |
| `-Distro Ubuntu-24.04` | Use this WSL distro. Without it, the script picks the distro that has `dockerd` and the Wazuh folder |
| `-WazuhDir`, `-VigilDir` | Paths inside WSL, if yours differ |
| `-OllamaUrl http://...:11434` | Check Ollama as Vigil's gateway would reach it |
| `-SkipWazuh`, `-SkipVigil` | Leave one out |
| `-Stop` | Stop Vigil (`shutdown_all.sh -d`) and Wazuh (`docker compose down`). Data is kept |
| `-RegisterAtLogon` | Run it automatically 1 minute after you sign in |

Vigil is skipped with a note if `~/vigil-lab/start.sh` does not exist yet.
