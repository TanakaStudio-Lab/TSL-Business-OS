// Webhook do WhatsApp Cloud API (Meta) -> reencaminha para outra ferramenta
// Sem dependências externas: apenas Node.js 18+.
const http = require("http");
const crypto = require("crypto");

const PORT = process.env.PORT || 3000;
const VERIFY_TOKEN = process.env.VERIFY_TOKEN || "";
const APP_SECRET = process.env.META_APP_SECRET || ""; // opcional: valida a assinatura da Meta
const FORWARD_URL = process.env.FORWARD_URL || "";     // opcional: Zapier, Make, n8n, CRM...

function validSignature(raw, header) {
  if (!APP_SECRET) return true;
  if (!header || !header.startsWith("sha256=")) return false;
  const expected = "sha256=" + crypto.createHmac("sha256", APP_SECRET).update(raw).digest("hex");
  const a = Buffer.from(expected), b = Buffer.from(header);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// Transforma o payload da Meta numa lista simples de mensagens
function simplify(body) {
  const out = [];
  for (const entry of body.entry || []) {
    for (const change of entry.changes || []) {
      const v = change.value || {};
      const names = Object.fromEntries((v.contacts || []).map(c => [c.wa_id, c.profile && c.profile.name]));
      for (const m of v.messages || []) {
        out.push({
          tipo: "mensagem",
          de: m.from,
          nome: names[m.from] || null,
          formato: m.type,
          texto: (m.text && m.text.body) || (m.button && m.button.text) ||
                 (m.interactive && JSON.stringify(m.interactive)) || null,
          id: m.id,
          data: m.timestamp ? new Date(Number(m.timestamp) * 1000).toISOString() : null,
          numero_negocio: v.metadata && v.metadata.display_phone_number,
        });
      }
      for (const s of v.statuses || []) {
        out.push({ tipo: "estado", para: s.recipient_id, estado: s.status, id: s.id,
                   data: s.timestamp ? new Date(Number(s.timestamp) * 1000).toISOString() : null });
      }
    }
  }
  return out;
}

async function forward(body) {
  if (!FORWARD_URL) return;
  try {
    const r = await fetch(FORWARD_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ eventos: simplify(body), original: body }),
    });
    console.log("Reencaminhado ->", r.status);
  } catch (e) {
    console.error("Erro ao reencaminhar:", e.message);
  }
}

http.createServer((req, res) => {
  const url = new URL(req.url, "http://x");

  if (url.pathname === "/" && req.method === "GET") {
    res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
    return res.end("Webhook WhatsApp ativo. Use /webhook");
  }

  if (url.pathname !== "/webhook") { res.writeHead(404); return res.end(); }

  // 1) Verificação da Meta
  if (req.method === "GET") {
    const ok = url.searchParams.get("hub.mode") === "subscribe" &&
               VERIFY_TOKEN && url.searchParams.get("hub.verify_token") === VERIFY_TOKEN;
    console.log(ok ? "Verificação OK" : "Verificação falhou");
    res.writeHead(ok ? 200 : 403);
    return res.end(ok ? url.searchParams.get("hub.challenge") : "Forbidden");
  }

  // 2) Eventos (mensagens recebidas, estados)
  if (req.method === "POST") {
    const chunks = [];
    req.on("data", c => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks);
      if (!validSignature(raw, req.headers["x-hub-signature-256"])) {
        console.warn("Assinatura inválida");
        res.writeHead(401); return res.end();
      }
      res.writeHead(200); res.end("EVENT_RECEIVED"); // responder logo à Meta
      let body;
      try { body = JSON.parse(raw.toString("utf8")); } catch { return; }
      console.log("Evento:", JSON.stringify(simplify(body)));
      forward(body);
    });
    return;
  }

  res.writeHead(405); res.end();
}).listen(PORT, () => console.log("A ouvir na porta", PORT));
