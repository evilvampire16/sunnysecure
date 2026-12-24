import httpx


async def remove_devices(session: httpx.AsyncClient, token: str, devices: dict | None, on_progress=None):
    def _progress(msg):
        if on_progress:
            try:
                on_progress(msg)
            except Exception:
                pass

    if not isinstance(devices, dict):
        print("[~] - No devices payload to remove")
        _progress("Devices: none found")
        return {"found": 0, "removed": [], "failed": []}

    device_list = devices.get("devices") or []
    if not device_list:
        print("[~] - No devices to remove")
        _progress("Devices: none found")
        return {"found": 0, "removed": [], "failed": []}

    valid_devices = [
        d for d in device_list
        if isinstance(d, dict) and d.get("id")
    ]
    if not valid_devices:
        _progress("Devices: none with valid IDs found")
        return {"found": 0, "removed": [], "failed": []}

    _progress(f"Devices: found {len(valid_devices)} linked device(s) — unlinking…")
    removed = []
    failed = []
    last_model = "Unknown"
    for device in valid_devices:
        last_model = device.get("model") or device.get("id") or "Unknown"
        try:
            resp = await session.post(
                url="https://account.microsoft.com/devices/api/disclaim",
                headers={
                    "Accept": "application/json, text/plain, */*",
                    "X-Requested-With": "XMLHttpRequest",
                    "Content-Type": "application/json",
                    "__RequestVerificationToken": token,
                    "Correlation-Context": (
                        "v=1,ms.b.tel.market=en-US,"
                        "ms.b.qos.rootOperationName=Devices.Disclaim,"
                        "ms.b.tel.scenario=ust.amc.devices.disclaim,"
                        "ms.c.ust.scenarioStep=Index"
                    ),
                },
                json={"deviceId": device["id"]},
            )
            if resp.status_code < 400:
                removed.append(last_model)
                _progress(f"Device unlinked: {last_model}")
            else:
                failed.append(last_model)
                _progress(f"Device unlink failed: {last_model} (HTTP {resp.status_code})")
        except Exception as exc:
            failed.append(last_model)
            _progress(f"Device unlink failed: {last_model} ({exc.__class__.__name__})")

    summary = f"Devices: unlinked {len(removed)} of {len(valid_devices)}"
    if failed:
        summary += f" ({len(failed)} failed)"
    _progress(summary)
    print(f"[~] - Removed Device ({last_model})")
    return {"found": len(valid_devices), "removed": removed, "failed": failed}
