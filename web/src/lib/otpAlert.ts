let audioCtx: AudioContext | null = null;

function playOtpSound() {
  try {
    const AC =
      window.AudioContext ||
      (window as unknown as { webkitAudioContext?: typeof AudioContext })
        .webkitAudioContext;
    if (!AC) return;
    audioCtx = audioCtx || new AC();
    if (audioCtx.state === "suspended") {
      void audioCtx.resume();
    }
    const now = audioCtx.currentTime;
    [880, 1175, 880].forEach((freq, idx) => {
      if (!audioCtx) return;
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.type = "sine";
      osc.frequency.value = freq;
      const start = now + idx * 0.22;
      gain.gain.setValueAtTime(0.0001, start);
      gain.gain.exponentialRampToValueAtTime(0.22, start + 0.02);
      gain.gain.exponentialRampToValueAtTime(0.0001, start + 0.18);
      osc.connect(gain);
      gain.connect(audioCtx.destination);
      osc.start(start);
      osc.stop(start + 0.2);
    });
  } catch {
    // Audio is best-effort.
  }
}

export async function requestOtpNotificationPermission() {
  try {
    if (
      typeof window !== "undefined" &&
      "Notification" in window &&
      Notification.permission === "default"
    ) {
      await Notification.requestPermission();
    }
  } catch {
    // Permission prompts can be blocked outside a user gesture.
  }
}

export function notifyOtpPrompt(email?: string, title?: string) {
  playOtpSound();
  try {
    if (
      typeof window !== "undefined" &&
      "Notification" in window &&
      Notification.permission === "granted"
    ) {
      const n = new Notification(title || "Verification code required", {
        body: email
          ? `Enter the code sent to ${email}`
          : "Enter the verification code to continue securing.",
        tag: "autosecure-otp",
      });
      n.onclick = () => {
        try {
          window.focus();
          n.close();
        } catch {
          // ignore
        }
      };
    }
  } catch {
    // Browser notification is best-effort.
  }
}
