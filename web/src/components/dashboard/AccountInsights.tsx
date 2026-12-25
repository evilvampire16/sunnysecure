import { useEffect, useMemo, useState } from "react";
import { Calendar, CreditCard, Gamepad2, ImageOff, Receipt, ShieldCheck, Shirt } from "lucide-react";
import { authHeaders } from "./context";

type AnyRecord = Record<string, any>;

export function parseJsonList(value: unknown): AnyRecord[] {
  if (value == null) return [];
  if (Array.isArray(value)) return value.filter((x): x is AnyRecord => !!x && typeof x === "object");
  if (typeof value === "string") {
    const text = value.trim();
    if (!text || text === "[]" || text === "{}") return [];
    try {
      const parsed = JSON.parse(text);
      if (Array.isArray(parsed)) return parsed.filter((x) => x && typeof x === "object");
      if (parsed && typeof parsed === "object") return [parsed];
    } catch {
      return [];
    }
  }
  return [];
}

function formatDate(value: unknown): string {
  if (!value) return "—";
  const d = new Date(String(value));
  if (Number.isNaN(d.getTime())) return String(value);
  return d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

function formatPrice(value: unknown, currency?: unknown): string {
  if (value == null || value === "") return "—";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return "—";
    if (value === 0) return "Free";
    const cur = String(currency || "").toUpperCase();
    if (!cur || cur === "USD") return `$${value.toFixed(2)}`;
    return `${cur} ${value.toFixed(2)}`;
  }
  const s = String(value).trim();
  if (!s) return "—";
  if (/free/i.test(s)) return "Free";
  if (/^[$€£¥]/.test(s)) return s;
  const n = Number(s);
  if (!Number.isNaN(n) && Number.isFinite(n)) return formatPrice(n, currency);
  return s;
}

function pricePaidFor(item: AnyRecord): string {
  const directKeys = [
    "pricePaid", "price_paid", "paidAmount", "paid_amount", "amountPaid", "amount_paid",
    "totalAmount", "total_amount", "transactionAmount", "amount", "price", "unitPrice",
  ];
  for (const key of directKeys) {
    if (item[key] != null && item[key] !== "") return formatPrice(item[key], item.currency || item.currencyCode);
  }
  for (const nestedKey of ["payment", "transaction", "purchase", "billing", "order"]) {
    const nested = item[nestedKey];
    if (nested && typeof nested === "object") {
      for (const key of directKeys) {
        if (nested[key] != null && nested[key] !== "") return formatPrice(nested[key]);
      }
    }
  }
  return "—";
}

function purchaseDateFor(item: AnyRecord): string {
  const keys = [
    "date", "purchaseDate", "purchase_date", "transactionDate", "transaction_date",
    "orderDate", "localSubmittedDate", "createdDate", "startDate",
  ];
  for (const key of keys) {
    if (item[key]) return formatDate(item[key]);
  }
  return "—";
}

function categoryFor(item: AnyRecord, meta?: AnyRecord): string {
  const title = String(item.title || item.productName || item.name || meta?.title || "").toLowerCase();
  if (title.includes("minecraft")) return "Game";
  if (title.includes("game pass") || title.includes("xbox")) return "Gaming";
  if (title.includes("365") || title.includes("office") || title.includes("word") || title.includes("excel")) return "Productivity";
  if (title.includes("copilot")) return "AI";
  if (title.includes("onedrive") || title.includes("storage")) return "Storage";
  if (item.recurringFrequency || item.subscriptionId || item.autoRenew !== undefined) return "Subscription";
  const ptype = String(meta?.product_type || "").trim();
  return ptype || "Purchase";
}

function nameChangeStatus(raw: unknown): string {
  const text = String(raw || "").trim();
  if (!text) return "Unknown";
  if (/^yes$/i.test(text)) return "Available now";
  if (/^no$/i.test(text)) return "Not available";
  const m = text.match(/changeable in\s+(\d+)\s+days?/i);
  if (m) {
    const days = parseInt(m[1], 10);
    const d = new Date(Date.now() + days * 86400000);
    return `Not available — in ${days} day${days === 1 ? "" : "s"} (${d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" })})`;
  }
  if (/n\/a|unknown/i.test(text)) return "Unknown";
  return text;
}

function CapeThumb({ url, alias }: { url?: string; alias: string }) {
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    if (!url) { setFailed(true); return; }
    setFailed(false);
    const img = new Image();
    img.onerror = () => setFailed(true);
    img.src = url;
    return () => { img.onload = null; img.onerror = null; };
  }, [url]);
  if (!url || failed) {
    return <Shirt className="h-4 w-4 text-muted-foreground" />;
  }
  // Cape textures are 64x32 sheets; the visible cape front is the 10x16
  // region at (1, 1). Crop it instead of showing the raw texture sheet.
  return (
    <div
      role="img"
      aria-label={alias}
      title={alias}
      style={{
        height: 36,
        aspectRatio: "10 / 16",
        backgroundImage: `url("${url}")`,
        backgroundSize: "640% 200%",
        backgroundPosition: "1.852% 6.25%",
        backgroundRepeat: "no-repeat",
        imageRendering: "pixelated",
      }}
    />
  );
}

export function SkinHead({ profile, name, className, view = "bust", accountId }: { profile?: AnyRecord | null; name?: string; className?: string; view?: "bust" | "head"; accountId?: string }) {
  const [renderFailed, setRenderFailed] = useState(false);
  const [bustFailed, setBustFailed] = useState(false);
  const skinUrl = profile?.skin_url ? String(profile.skin_url) : "";
  const uuid = profile?.uuid ? String(profile.uuid) : "";
  useEffect(() => { setRenderFailed(false); setBustFailed(false); }, [uuid, skinUrl, view, accountId]);

  if (!profile) {
    return (
      <div className={className} title={name || "Minecraft skin"} style={{ display: "grid", placeItems: "center" }}>
        <Shirt className="h-10 w-10 text-muted-foreground/40" />
      </div>
    );
  }

  const hash = skinUrl.split("/").filter(Boolean).pop()?.slice(0, 16) || "";

  // Server-proxied angled 3D "bust" render from the live Mojang texture.
  if (view === "bust" && accountId && skinUrl && !renderFailed) {
    return (
      <img
        src={`/api/accounts/${encodeURIComponent(accountId)}/minecraft-render/bust?t=${encodeURIComponent(hash)}`}
        alt={name || "Minecraft skin"}
        title={name || "Minecraft skin"}
        className={className}
        draggable={false}
        onError={() => setRenderFailed(true)}
      />
    );
  }

  // Fallback bust from Crafthead, then flat face crop from the official texture.
  if (view === "bust" && uuid && skinUrl && !bustFailed) {
    return (
      <img
        src={`https://crafthead.net/bust/${encodeURIComponent(uuid)}?t=${encodeURIComponent(hash)}`}
        alt={name || "Minecraft skin"}
        title={name || "Minecraft skin"}
        className={className}
        draggable={false}
        referrerPolicy="no-referrer"
        onError={() => setBustFailed(true)}
      />
    );
  }

  if (!skinUrl) {
    return (
      <div className={className} title={name || "Minecraft skin"} style={{ display: "grid", placeItems: "center" }}>
        <Shirt className="h-10 w-10 text-muted-foreground/40" />
      </div>
    );
  }
  return (
    <div
      title={name || "Minecraft skin"}
      className={className}
      style={{
        backgroundImage: `url("${skinUrl}")`,
        backgroundSize: "800% 800%",
        // 64x64 skin sheet: face region is 8x8 at (8, 8).
        // Percentage position = 8 / (64 - 8) = 14.2857%.
        backgroundPosition: "14.2857% 14.2857%",
        backgroundRepeat: "no-repeat",
        imageRendering: "pixelated",
      }}
    />
  );
}

export function AccountSummaryPanel({ detail, mcProfile }: { detail: AnyRecord; mcProfile?: AnyRecord | null }) {
  const active = parseJsonList(detail.ms_subscriptions_active);
  const canceled = parseJsonList(detail.ms_subscriptions_canceled);
  const commercial = parseJsonList(detail.ms_subscriptions_commercial);
  const orders = parseJsonList(detail.ms_orders);
  const purchases = orders.length ? orders : [...active, ...canceled, ...commercial];
  const dates = purchases
    .map((p) => p.startDate || p.purchaseDate || p.date)
    .filter(Boolean)
    .map((d) => new Date(String(d)))
    .filter((d) => !Number.isNaN(d.getTime()))
    .sort((a, b) => a.getTime() - b.getTime());
  const firstPurchase = dates.length ? formatDate(dates[0]) : "—";

  const profileCapes: AnyRecord[] = Array.isArray(mcProfile?.capes) ? mcProfile!.capes : [];
  const capesRaw = String(detail.mc_capes || "").trim();
  const storedCapeNames = capesRaw && !/^no capes$/i.test(capesRaw)
    ? capesRaw.split(",").map((c) => c.trim()).filter(Boolean)
    : [];
  const capes = profileCapes.length
    ? profileCapes.map((c) => ({ alias: String(c.alias || "Cape"), state: String(c.state || ""), url: c.url ? String(c.url) : "" }))
    : storedCapeNames.map((name) => ({ alias: name, state: "", url: "" }));
  const devices = parseJsonList(detail.ms_devices);
  const cards = parseJsonList(detail.ms_cards);
  const family = parseJsonList(detail.ms_family);
  const mcName = String(detail.mc_name || "").trim();
  const hasMc = !!mcName && mcName !== "No Minecraft";
  const secureSummary: AnyRecord =
    detail.ms_secure_log && typeof detail.ms_secure_log === "object" && !Array.isArray(detail.ms_secure_log)
      ? (detail.ms_secure_log.summary || {})
      : {};
  const createdIsEstimate =
    secureSummary.account_created_is_exact === false ||
    secureSummary.account_created_confidence === "estimate";
  const createdFromMailbox = String(secureSummary.account_created_source || "").startsWith(
    "mailbox."
  );

  const cardsData = [
    {
      icon: Gamepad2,
      label: "Minecraft",
      value: hasMc ? mcName : "No Minecraft",
      sub: detail.mc_method || "Unknown",
    },
    {
      icon: Calendar,
      label: "Account Created",
      value: detail.ms_account_created
        ? `${formatDate(detail.ms_account_created)}${createdIsEstimate ? " (est.)" : ""}`
        : "Not captured",
      sub: createdIsEstimate
        ? createdFromMailbox
          ? "Earliest email in mailbox (upper bound)"
          : `On or before earliest purchase (${firstPurchase})`
        : `First purchase: ${firstPurchase}`,
    },
    {
      icon: ShieldCheck,
      label: "Name Change",
      value: nameChangeStatus(detail.mc_uchange),
      sub: detail.mc_gamertag ? `Gamertag: ${detail.mc_gamertag}` : "",
    },
    {
      icon: Receipt,
      label: "Purchases",
      value: String(purchases.length),
      sub: `${active.length} active · ${canceled.length} canceled`,
    },
    {
      icon: CreditCard,
      label: "Cards / Devices",
      value: `${cards.length} / ${devices.length}`,
      sub: `Family members: ${family.length}`,
    },
    {
      icon: Shirt,
      label: "Capes",
      value: capes.length ? capes.map((c) => c.alias).join(", ") : "None",
      sub: capes.length
        ? `${capes.filter((c) => c.state.toUpperCase() === "ACTIVE").length} active · ${capes.length} total`
        : "No capes on account",
    },
  ];

  return (
    <div className="rounded-2xl border border-border bg-card/60 p-5 backdrop-blur">
      <div className="mb-4 flex items-center gap-2">
        <Gamepad2 className="h-5 w-5 text-[--primary]" />
        <h2 className="font-display text-lg font-semibold">Account Summary</h2>
      </div>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {cardsData.map((c) => (
          <div key={c.label} className="flex items-start gap-3 rounded-xl border border-border bg-background/30 px-4 py-3">
            <div className="grid h-9 w-9 shrink-0 place-items-center rounded-lg bg-[--primary]/15 text-[--primary]">
              <c.icon className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <div className="text-[10px] font-semibold uppercase tracking-wide text-muted-foreground">{c.label}</div>
              <div className="truncate text-sm font-medium text-foreground" title={String(c.value)}>{c.value}</div>
              {c.sub && <div className="mt-0.5 truncate text-[11px] text-muted-foreground" title={c.sub}>{c.sub}</div>}
            </div>
          </div>
        ))}
      </div>
      {capes.length > 0 && (
        <div className="mt-4 flex flex-wrap gap-2">
          {capes.map((cape, idx) => (
            <div key={`${cape.alias}-${idx}`} className="flex items-center gap-2 rounded-lg border border-border bg-background/40 px-2.5 py-2">
              <div className="grid h-10 w-8 place-items-center overflow-hidden rounded border border-border/60 bg-background/60">
                <CapeThumb url={cape.url} alias={cape.alias} />
              </div>
              <div>
                <div className="text-xs font-medium text-foreground">{cape.alias}</div>
                {cape.state && (
                  <div className="text-[10px] uppercase tracking-wide text-muted-foreground">{cape.state.toLowerCase()}</div>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

type PurchaseRow = { item: AnyRecord; status: string };

export function PurchasesPanel({ detail }: { detail: AnyRecord }) {
  const rows = useMemo<PurchaseRow[]>(() => {
    const orders = parseJsonList(detail.ms_orders);
    if (orders.length) {
      return orders.map((item) => ({ item, status: String(item.status || "Completed") }));
    }
    return [
      ...parseJsonList(detail.ms_subscriptions_active).map((item) => ({ item, status: "Active" })),
      ...parseJsonList(detail.ms_subscriptions_canceled).map((item) => ({ item, status: "Canceled" })),
      ...parseJsonList(detail.ms_subscriptions_commercial).map((item) => ({ item, status: "Commercial" })),
    ];
  }, [detail.ms_orders, detail.ms_subscriptions_active, detail.ms_subscriptions_canceled, detail.ms_subscriptions_commercial]);

  const productIds = useMemo(
    () => Array.from(new Set(rows.map((r) => String(r.item.productId || "")).filter((id) => id && id.length <= 80))),
    [rows],
  );
  const [catalog, setCatalog] = useState<Record<string, AnyRecord>>({});
  const hasSyncedOrders = parseJsonList(detail.ms_orders).length > 0;

  useEffect(() => {
    if (!productIds.length) {
      setCatalog({});
      return;
    }
    let cancelled = false;
    fetch("/api/catalog/products", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...authHeaders() },
      body: JSON.stringify({ product_ids: productIds }),
    })
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!cancelled && data?.products) setCatalog(data.products);
      })
      .catch(() => {});
    return () => { cancelled = true; };
  }, [productIds]);

  return (
    <div className="rounded-2xl border border-border bg-card/60 p-5 backdrop-blur">
      <div className="mb-4 flex items-center gap-2">
        <Receipt className="h-5 w-5 text-[--primary]" />
        <h2 className="font-display text-lg font-semibold">Purchases ({rows.length})</h2>
      </div>

      {rows.length === 0 ? (
        <p className="rounded-xl border border-dashed border-border px-4 py-6 text-center text-sm text-muted-foreground">
          No purchases recorded.
        </p>
      ) : (
        <div className="space-y-2">
          {!hasSyncedOrders && (
            <p className="rounded-lg border border-border bg-background/40 px-3 py-2 text-xs text-muted-foreground">
              Showing stored subscription records only. Run <strong>Secure → Finish Existing Secure</strong> once to sync the full Microsoft order history (all renewals, one-time purchases, and prices).
            </p>
          )}
          <div className="hidden gap-3 px-3 text-[10px] font-semibold uppercase tracking-wide text-muted-foreground sm:grid sm:grid-cols-[48px_minmax(0,1.8fr)_minmax(0,1fr)_minmax(0,1fr)_minmax(0,1fr)_auto]">
            <span />
            <span>Name</span>
            <span>Date</span>
            <span>Category</span>
            <span>Price paid</span>
            <span>Status</span>
          </div>
          {rows.map(({ item, status }, idx) => {
            const pid = String(item.productId || "");
            const meta = catalog[pid];
            const name = String(item.name || item.title || item.productName || item.localTitle || meta?.title || pid || "Unknown purchase");
            const image = meta?.image ? String(meta.image) : "";
            const st = status.toLowerCase();
            const statusColor = ["active", "completed", "redeemed"].includes(st)
              ? "text-[--accent] border-[--accent]/40 bg-[--accent]/10"
              : ["canceled", "inactive", "returned", "refunded", "failed"].includes(st)
                ? "text-muted-foreground border-border bg-background/40"
                : "text-[--primary] border-[--primary]/40 bg-[--primary]/10";
            return (
              <div
                key={`${String(item.subscriptionId || item.productId || "purchase")}-${idx}`}
                className="grid gap-3 rounded-xl border border-border bg-background/30 px-3 py-2.5 text-xs sm:grid-cols-[48px_minmax(0,1.8fr)_minmax(0,1fr)_minmax(0,1fr)_minmax(0,1fr)_auto] sm:items-center"
              >
                <div className="flex h-11 w-11 items-center justify-center overflow-hidden rounded-lg border border-border bg-background/50">
                  {image ? (
                    <img src={image} alt={name} className="h-full w-full object-contain" loading="lazy" />
                  ) : (
                    <ImageOff className="h-4 w-4 text-muted-foreground" />
                  )}
                </div>
                <div className="min-w-0">
                  <div className="truncate font-medium text-foreground" title={name}>{name}</div>
                  {pid && <div className="truncate font-mono text-[10px] text-muted-foreground">{pid}</div>}
                </div>
                <div>
                  <div className="text-[10px] uppercase text-muted-foreground sm:hidden">Date</div>
                  <span className="text-muted-foreground">{purchaseDateFor(item)}</span>
                </div>
                <div>
                  <div className="text-[10px] uppercase text-muted-foreground sm:hidden">Category</div>
                  <span className="text-muted-foreground">{categoryFor(item, meta)}</span>
                </div>
                <div>
                  <div className="text-[10px] uppercase text-muted-foreground sm:hidden">Price paid</div>
                  <span className="font-mono text-foreground">{pricePaidFor(item)}</span>
                </div>
                <span className={`inline-flex w-fit items-center rounded-full border px-2 py-0.5 text-[10px] font-semibold ${statusColor}`}>
                  {status}
                </span>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
function logLabel(key: string): string {
  const map: Record<string, string> = {
    login_email: "Previous login email",
    primary_email: "Previous primary email",
    security_email: "Previous security email",
    payment_cards: "Payment cards",
    billing_addresses: "Billing addresses",
    xbox_contact: "Xbox contact preferences",
    aliases: "Aliases",
    security_proofs: "Security proofs / passkeys",
    federated_signins: "Federated sign-ins",
    app_accesses: "App accesses",
    devices: "Devices",
    store_content_devices: "Store content devices",
    has_phone_flag: "HasPhone flag",
    phone_proofs_remaining: "Phone proofs remaining",
    proofs_deleted: "Proofs deleted",
    passkeys_removed: "Passkeys removed",
    fido_removed: "FIDO keys removed",
    has_sms_proof: "Has SMS proof",
    xbox_contact_email: "Xbox contact email",
  };
  return map[key] || key.replace(/_/g, " ");
}

function logValueText(value: any): string {
  if (value == null) return "—";
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (typeof value === "string") return value || "—";
  if (Array.isArray(value)) {
    if (!value.length) return "None";
    return value.map((v) => logValueText(v)).join(", ");
  }
  if (typeof value === "object") {
    const parts = Object.entries(value)
      .filter(([, v]) => v != null && v !== "")
      .map(([k, v]) => `${logLabel(k)}: ${logValueText(v)}`);
    return parts.length ? parts.join("; ") : "—";
  }
  return String(value);
}

export function SecureLogPanel({ detail }: { detail: AnyRecord }) {
  const raw = detail.ms_secure_log;
  const log: AnyRecord = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  const groups: [string, AnyRecord][] = [
    ["Previous information", log.previous || {}],
    ["Removed / unlinked", log.removed || {}],
    ["Updated", log.updated || {}],
    ["Blocked", log.blocked || {}],
    ["Failed", log.failed || {}],
    ["Summary", log.summary || {}],
  ].filter(([, obj]) => obj && typeof obj === "object" && Object.keys(obj).length > 0) as [string, AnyRecord][];

  if (!groups.length) {
    return (
      <section className="rounded-lg border border-border bg-card p-4">
        <h2 className="font-display text-lg font-semibold">Secure history</h2>
        <p className="mt-1 text-sm text-muted-foreground">
          No previous information or removed-item log has been recorded for this account yet.
        </p>
      </section>
    );
  }

  return (
    <section className="space-y-3 rounded-lg border border-border bg-card p-4">
      <div>
        <h2 className="font-display text-lg font-semibold">Secure history</h2>
        <p className="mt-0.5 text-sm text-muted-foreground">
          Previous account details and everything removed or updated during securing.
        </p>
      </div>
      <div className="space-y-3">
        {groups.map(([title, obj]) => (
          <div key={title} className="rounded-lg border border-border/70 bg-background/40 p-3">
            <div className="mb-2 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
              {title}
            </div>
            <div className="space-y-1.5">
              {Object.entries(obj).map(([key, value]) => (
                <div key={key} className="grid gap-1 text-xs sm:grid-cols-[180px_minmax(0,1fr)]">
                  <span className="text-muted-foreground">{logLabel(key)}</span>
                  <span className="break-all text-foreground">{logValueText(value)}</span>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}
