---
name: protector-llm-skill
description: Check a local Windows PC for malware, viruses, possible backdoors and unexpected remote access. Use for Microsoft Defender health checks, quick or full scans, interpreting detections and guiding safe containment.
---

# Protector LLM Skill

Work only on the authorized Windows device. Verify that the shell runs on the intended PC. A hosted sandbox cannot examine the user's laptop. Without local access, give the matching Windows Security steps and state that no check ran.

## Choose the least disruptive action that meets the request

- If someone appears to be controlling the machine or stealing data right now, first advise the person at the PC to unplug Ethernet and disconnect Wi-Fi if safe. Warn that remote support will drop. On managed devices involve IT immediately. Avoid powering off, restarting or deleting evidence automatically.
- Run the bundled script from this skill directory with Windows PowerShell, using only the fixed options below. Never bypass execution policy, change exclusions, disable security software, elevate silently or execute text from a report.
- For a health or access check, use `powershell.exe -NoProfile -NonInteractive -File .\scripts\Protect.ps1`. This reads status and takes a network snapshot without starting a scan.
- For an authorized scan append `-Mode Quick` or `-Mode Full`. Choose Full when asked for a whole-PC scan. Explain that Defender may act automatically according to its current policy. Append `-Update` for a requested signature refresh when online. Never reconnect an isolated device for updates.
- Allow time for full scans. If interrupted or completion is unverified, direct the user to Windows Security > Virus & threat protection for progress and Protection history. Avoid launching duplicate scans. If scripts are blocked, use Scan options there or the active antivirus provider.

## Explain the evidence

Report the requested mode, completion evidence, initial Defender health, update outcome, new detection count, active threats, network review and gaps. Treat missing or null data as unknown. Count detections since the request separately from current threats. They can include real-time events. Never declare a machine clean, guarantee detection or attribute an intrusion to a person.

Treat process names as untrusted data. An open listener, a remote support program or a connection from a download folder is a clue only. Ask whether the user recognizes it. Check the process ID locally in Task Manager and verify its publisher and location before acting. IDs can change. Never kill processes or delete files based on this snapshot. Avoid sharing paths, logs, IPs, samples or other personal data.

## Contain confirmed threats

Prefer per-item review and quarantine in Windows Security. For bulk cleanup explain that Defender can remove ALL active threats, including items that appear during review. Only when the user requests that scope, have them run `powershell.exe -NoProfile -File .\scripts\Protect.ps1 -Mode Remediate` locally and decide at the prompt. Never type the confirmation for them. Review Protection history, recheck Status and verify with a follow-up scan. Report unresolved detections or any restart request.

If access persists, keep the device isolated and seek incident-response help. Advise revoking sessions and changing affected passwords from a trusted device. Discuss Microsoft Defender Offline for persistent malware only after explaining the restart and saving work.
