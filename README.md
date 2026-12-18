# Protector LLM Skill

A Windows security skill for assistants that can run local PowerShell. Microsoft Defender performs the antivirus scan. The assistant explains the results and helps you decide what to do next.

> **Someone controlling your PC right now?** If safe, unplug Ethernet and disconnect Wi-Fi. This also ends remote support. Contact your IT or security team from a trusted device. A scan alone cannot tell you whether data was stolen.

## Get started

Clone this repository or download and extract the ZIP. Review the script before running it. Open PowerShell in the repository folder on the Windows PC you want to check. Use an administrator session if Defender requires it. If scripts are blocked, use Windows Security directly and keep your execution policy intact.

| Goal | Command |
| --- | --- |
| Read Defender status and review network activity | `.\scripts\Protect.ps1` |
| Run a quick scan | `.\scripts\Protect.ps1 -Mode Quick` |
| Refresh signatures online and run a full scan | `.\scripts\Protect.ps1 -Mode Full -Update` |
| Run a full scan while disconnected | `.\scripts\Protect.ps1 -Mode Full` |

For an assistant with Agent Skills support, add this folder as `protector-llm-skill` to its skills directory. Keep `SKILL.md`, `agents` and `scripts` together. The assistant needs an authorized shell on the target PC. A chat window alone cannot access it.

> Use Protector LLM Skill to run a full scan of this Windows PC. Explain any active threats and flag remote access tools I should review. Ask before bulk cleanup.

## Read the report

- **Scan** reports a new completion only when Defender's corresponding start and end timestamps advance into the request window. If unverified, check Windows Security before starting another scan. A full scan can take hours and is subject to Defender's settings and exclusions.
- **Active threats** lists current Defender detections. An empty array means none were reported as active. A null value means unavailable or unchecked. **Detections since request** counts new history entries, including possible real-time detections or items already handled.
- **Network snapshot** flags selected remote support program names and processes in temporary, download or recycle folders with non-loopback TCP activity. Use Task Manager to check the listed process IDs locally. Legitimate programs can match. This snapshot can miss renamed tools, inaccessible paths, short connections, UDP and dormant backdoors.
- **Warnings** identify gaps such as disabled protection or failed updates. A failed update still allows scanning with installed signatures. No tool can rule out every infection or prove that data was never copied.

## Respond safely

Open **Windows Security > Virus & threat protection > Protection history**. Review individual detections and use the recommended action. Existing Defender policies may automatically quarantine or remove files during a scan.

For bulk cleanup only, run `.\scripts\Protect.ps1 -Mode Remediate` interactively. Review the list. Press Enter to cancel. Confirming requests removal of **all active threats** via `Remove-MpThreat`. The script checks for changed IDs before removal, but new detections can still arrive. Review Protection history again and repeat the status check. For persistent threats, consider Microsoft Defender Offline under Scan options. Save work first because it restarts Windows.

The script never powers down your PC, ends processes, changes firewall rules or sends reports to a server. It omits full paths, IP addresses and command lines. Defender's own cloud protection and sample submission settings still apply. An AI host may receive command output. Keep sensitive results local.

## Test without scanning

Run `pwsh -NoProfile -NonInteractive -File .\tests\Smoke.ps1`. The tests substitute simulated Windows commands, including for removal. They exercise report logic and failure handling without malware samples. They do not measure real detection rates. PowerShell 7 was used for the simulated tests. Live Defender operations require validation on the target Windows installation.

## References

- [Microsoft Defender scan coverage](https://learn.microsoft.com/en-us/defender-endpoint/schedule-antivirus-scans)
- [Defender PowerShell commands](https://learn.microsoft.com/en-us/powershell/module/defender/)
- [Bulk threat removal](https://learn.microsoft.com/en-us/powershell/module/defender/remove-mpthreat)
- [CISA incident response guidance](https://www.cisa.gov/stopransomware/ransomware-guide)
