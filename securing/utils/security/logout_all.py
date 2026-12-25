import httpx

async def logout_all(session: httpx.AsyncClient, apicanary: str):
    # Logout of all devices
    
    remove = await session.post(
        "https://account.live.com/API/Proofs/DeleteDevices",
        headers = {
            "canary": apicanary
        },
        json = {
            "uiflvr": 1001,
            "uaid": "abd2ca2a346c43c198c9ca7e4255f3bc",
            "scid": 100109,
            "hpgid": 201030
        },
        follow_redirects = False
    )
    
    if remove.status_code == 200:
        try:
            data = remove.json()
        except Exception:
            data = None
        err_code = None
        if isinstance(data, dict) and data.get("error"):
            err = data.get("error")
            err_code = err.get("code") if isinstance(err, dict) else err
        if err_code:
            print(f"[X] - Failed to logout of all devices (error={err_code})")
            return False
        print("[+] - Sucessfully Logout all devices")
        return True
    else:
        print("[X] - Failed to logout of all devices")
        return False
