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

function formatPrice(value: unknown): string {
  if (value == null || value === "") return "—";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return "—";
    return `$${value.toFixed(2)}`;
  }
  const s = String(value).trim();
  if (!s) return "—";
  if (/^[$€£¥]/.test(s)) return s;
  const n = Number(s);
  if (!Number.isNaN(n) && Number.isFinite(n)) return `$${n.toFixed(2)}`;
  return s;
}

function pricePaidFor(item: AnyRecord): string {
  const directKeys = [
    "pricePaid", "price_paid", "paidAmount", "paid_amount", "amountPaid", "amount_paid",
    "totalAmount", "total_amount", "transactionAmount", "amount", "price", "unitPrice",
  ];
  for (const key of directKeys) {
    if (item[key] != null && item[key] !== "") return formatPrice(item[key]);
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
    "purchaseDate", "purchase_date", "transactionDate", "transaction_date",
    "orderDate", "createdDate", "startDate", "date",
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

export function AccountSummaryPanel({ detail }: { detail: AnyRecord }) {
  const active = parseJsonList(detail.ms_subscriptions_active);
  const canceled = parseJsonList(detail.ms_subscriptions_canceled);
  const commercial = parseJsonList(detail.ms_subscriptions_commercial);
  const purchases = [...active, ...canceled, ...commercial];
  const dates = purchases
    .map((p) => p.startDate || p.purchaseDate || p.date)
    .filter(Boolean)
    .map((d) => new Date(String(d)))
    .filter((d) => !Number.isNaN(d.getTime()))
    .sort((a, b) => a.getTime() - b.getTime());
  const firstPurchase = dates.length ? formatDate(dates[0]) : "—";

  const capesRaw = String(detail.mc_capes || "").trim();
  const capes = capesRaw && !/^no capes$/i.test(capesRaw)
    ? capesRaw.split(",").map((c) => c.trim()).filter(Boolean)
    : [];
  const devices = parseJsonList(detail.ms_devices);
  const cards = parseJsonList(detail.ms_cards);
  const family = parseJsonList(detail.ms_family);
  const mcName = String(detail.mc_name || "").trim();
  const hasMc = !!mcName && mcName !== "No Minecraft";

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
      value: detail.ms_account_created ? formatDate(detail.ms_account_created) : "Not captured",
      sub: `First purchase: ${firstPurchase}`,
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
      value: capes.length ? capes.join(", ") : "None",
      sub: detail.secured_at ? `Secured: ${formatDate(detail.secured_at)}` : "",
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
    </div>
  );
}

type PurchaseRow = { item: AnyRecord; status: "Active" | "Canceled" | "Commercial" };

export function PurchasesPanel({ detail }: { detail: AnyRecord }) {
  const rows = useMemo<PurchaseRow[]>(() => [
    ...parseJsonList(detail.ms_subscriptions_active).map((item) => ({ item, status: "Active" as const })),
    ...parseJsonList(detail.ms_subscriptions_canceled).map((item) => ({ item, status: "Canceled" as const })),
    ...parseJsonList(detail.ms_subscriptions_commercial).map((item) => ({ item, status: "Commercial" as const })),
  ], [detail.ms_subscriptions_active, detail.ms_subscriptions_canceled, detail.ms_subscriptions_commercial]);

  const productIds = useMemo(
    () => Array.from(new Set(rows.map((r) => String(r.item.productId || "")).filter((id) => id && id.length <= 80))),
    [rows],
  );
  const [catalog, setCatalog] = useState<Record<string, AnyRecord>>({});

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
            const name = String(item.title || item.productName || meta?.title || pid || "Unknown purchase");
            const image = meta?.image ? String(meta.image) : "";
            const statusColor = status === "Active"
              ? "text-[--accent] border-[--accent]/40 bg-[--accent]/10"
              : status === "Canceled"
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
