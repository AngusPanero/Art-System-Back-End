// Pendientes de Confirmación: lee la planilla de Google y guarda el seguimiento.
// Entra a Google con una cuenta de servicio (no con la cuenta de cada usuario): la planilla
// se comparte con el mail de esa cuenta y la credencial queda solo en el back.
const crypto = require("crypto");
const express = require("express");
const { rateLimit, ipKeyGenerator } = require("express-rate-limit");
const { google } = require("googleapis");
const verifyToken = require("../middleware/authMiddleware");
const adminMiddleware = require("../middleware/adminMiddleware");

const pendientesRouter = express.Router();

const ESTADOS = ["Sin gestionar", "IC pedida", "IC recibida", "Cerrado"];
const HOJA_SEG = "Seguimiento";
const ENCABEZADO = ["ID", "CUIL", "Apellido y Nombre", "Estudio", "Estado", "Comentario", "Usuario", "Fecha"];
const MAX_COMENTARIO = 2000;
const TIMEOUT = { timeout: 20_000 };

class HttpError extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
    this.publicCode = code;
  }
}

// ── Configuración ── si falta algo, esta ruta responde 503 y el resto de la app sigue andando.
const isProd = process.env.NODE_ENV === "production";
const cleanOrigin = (v) => String(v || "").trim().replace(/^(["'])(.*)\1$/, "$2").trim().replace(/\/+$/, "");
const ORIGINS = [process.env.FRONT_END, process.env.FRONT_END_WWW, isProd ? "" : process.env.LOCAL_HOST]
  .map(cleanOrigin)
  .filter((o) => /^https?:\/\/[^/\s]+$/.test(o));

// Opcional: uids separados por coma. Vacía = entra cualquier cuenta admin.
// Si el proyecto llega a tener más de un admin, cargala para elegir quiénes ven estos datos.
const UIDS = new Set(String(process.env.PENDIENTES_UIDS || "").split(",").map((u) => u.trim()).filter(Boolean));

const hash = (...partes) => crypto.createHash("sha256").update(JSON.stringify(partes)).digest("base64url").slice(0, 22);

// Una o varias planillas separadas por coma (acepta el ID o la URL completa).
// El navegador solo ve una clave derivada: nunca puede pedir una planilla que no esté en esta lista.
const PLANILLAS = new Map(
  String(process.env.PENDIENTES_SHEET_ID || "")
    .split(",")
    .map((v) => v.trim())
    .filter(Boolean)
    .map((v) => (/\/d\/([\w-]+)/.exec(v)?.[1] ?? v.split("/")[0]))
    .map((sheetId) => [hash(sheetId), sheetId])
);
const idsValidos = PLANILLAS.size > 0 && [...PLANILLAS.values()].every((v) => /^[\w-]{20,200}$/.test(v));

function crearCliente() {
  try {
    const json = JSON.parse(Buffer.from(String(process.env.GOOGLE_SA_JSON_B64 || ""), "base64").toString("utf8"));
    if (!json.client_email || !json.private_key || !idsValidos) return null;
    const auth = new google.auth.JWT({
      email: json.client_email,
      key: json.private_key,
      scopes: ["https://www.googleapis.com/auth/spreadsheets"],
    });
    return google.sheets({ version: "v4", auth });
  } catch {
    return null; // sin loguear el error: podría traer parte de la clave
  }
}
const sheets = crearCliente();
if (!sheets) console.error("Pendientes: falta o es inválida GOOGLE_SA_JSON_B64 o PENDIENTES_SHEET_ID");

// ── Protecciones ──
pendientesRouter.use(
  rateLimit({
    windowMs: 60 * 1000,
    limit: 60,
    keyGenerator: (req) =>
      ipKeyGenerator((process.env.BEHIND_CLOUDFLARE === "true" && req.get("cf-connecting-ip")) || req.ip || "0.0.0.0"),
    standardHeaders: "draft-8",
    legacyHeaders: false,
    message: { code: "rate-limit" },
  })
);
// Son datos personales y de salud: admin y, si hay lista, uid autorizado (del token verificado).
pendientesRouter.use(verifyToken, adminMiddleware);
pendientesRouter.use((req, res, next) => {
  if (!UIDS.size || UIDS.has(req.user?.uid)) return next();
  console.warn("Pendientes: acceso denegado al uid", String(req.user?.uid || "-").slice(0, 128));
  res.status(403).json({ code: "pendientes/forbidden" });
});
pendientesRouter.use((req, res, next) => {
  res.set("Cache-Control", "no-store");
  if (!sheets) return res.status(503).json({ code: "pendientes/not-configured" });
  next();
});

// Anti-CSRF: para guardar se exige un Origin propio y JSON.
function checkOrigin(req, res, next) {
  const origin = req.get("origin");
  if (!origin || !ORIGINS.includes(origin) || req.get("sec-fetch-site") === "cross-site") {
    return res.status(403).json({ code: "csrf/origin" });
  }
  if (!req.is("application/json")) return res.status(415).json({ code: "request/json-required" });
  next();
}

// Body chico; si viene roto o es enorme responde un código, sin detalles internos.
const parseJson = express.json({ limit: "20kb" });
const jsonChico = (req, res, next) =>
  parseJson(req, res, (err) => (err ? res.status(err.status === 413 ? 413 : 400).json({ code: "request/invalid" }) : next()));

// ── Lectura ──
const comillas = (titulo) => `'${String(titulo).replace(/'/g, "''")}'`;
const celda = (fila, i) => String(fila?.[i] ?? "");

function linkSeguro(v) {
  try {
    const u = new URL(v.trim());
    return u.protocol === "https:" ? u.href : null;
  } catch {
    return null;
  }
}

async function leerPlanilla(spreadsheetId) {
  const { data: meta } = await sheets.spreadsheets.get(
    { spreadsheetId, fields: "sheets.properties(title,index)" },
    TIMEOUT
  );
  const hojas = (meta.sheets || []).map((s) => s.properties).sort((a, b) => (a.index || 0) - (b.index || 0));
  if (!hojas.length) throw new HttpError(502, "pendientes/source-error");
  const haySeg = hojas.some((h) => h.title === HOJA_SEG);

  const { data } = await sheets.spreadsheets.values.batchGet(
    {
      spreadsheetId,
      ranges: [`${comillas(hojas[0].title)}!A3:K`, ...(haySeg ? [`${comillas(HOJA_SEG)}!A2:H`] : [])],
      valueRenderOption: "FORMATTED_VALUE",
    },
    TIMEOUT
  );
  const filas = data.valueRanges?.[0]?.values || [];
  const filasSeg = data.valueRanges?.[1]?.values || [];
  // Si la primera hoja importa datos de otra y perdió el permiso, A3 muestra #REF! o similar.
  if (celda(filas[0], 0).startsWith("#")) throw new HttpError(502, "pendientes/source-error");

  const seguimiento = new Map();
  filasSeg.forEach((f, i) => {
    const id = celda(f, 0);
    if (!id) return;
    seguimiento.set(id, {
      fila: i + 2,
      estado: celda(f, 4),
      comentario: celda(f, 5),
      usuario: celda(f, 6),
      actualizado: celda(f, 7),
    });
  });

  const repetidos = new Map();
  const casos = filas
    .filter((f) => celda(f, 0) && /pendiente de confirmaci/i.test(celda(f, 8)))
    .map((f) => {
      const id = `${celda(f, 0)}|${celda(f, 6)}`; // mismo ID que el Apps Script: comparten "Seguimiento"
      const n = (repetidos.get(id) || 0) + 1;
      repetidos.set(id, n);
      const s = seguimiento.get(id);
      return {
        key: `${id}#${n}`,
        id,
        organismo: celda(f, 1),
        establecimiento: celda(f, 2),
        cuil: celda(f, 3),
        nombre: celda(f, 4),
        puesto: celda(f, 5),
        estudio: celda(f, 6),
        fecha: celda(f, 7),
        observacion: celda(f, 9),
        link: linkSeguro(celda(f, 10)),
        estado: ESTADOS.includes(s?.estado) ? s.estado : ESTADOS[0],
        comentario: s?.comentario || "",
        usuario: s?.usuario || "",
        actualizado: s?.actualizado || "",
        version: s ? hash(s.estado, s.comentario, s.usuario, s.actualizado) : "",
      };
    });
  return { casos, seguimiento, haySeg };
}

// ── Escritura ── de a una por vez, para que dos guardados no elijan la misma fila.
let cola = Promise.resolve();
function enCola(fn) {
  const turno = cola.then(fn);
  cola = turno.catch(() => {});
  return turno;
}

const fechaFmt = new Intl.DateTimeFormat("es-AR", {
  timeZone: "America/Argentina/Buenos_Aires",
  day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit", hourCycle: "h23",
});
function ahora() {
  const p = Object.fromEntries(fechaFmt.formatToParts(new Date()).map((x) => [x.type, x.value]));
  return `${p.day}/${p.month}/${p.year} ${p.hour}:${p.minute}`;
}

async function crearHojaSeguimiento(spreadsheetId) {
  await sheets.spreadsheets.batchUpdate(
    {
      spreadsheetId,
      requestBody: {
        requests: [{ addSheet: { properties: { title: HOJA_SEG, gridProperties: { frozenRowCount: 1 } } } }],
      },
    },
    TIMEOUT
  );
  await sheets.spreadsheets.values.update(
    {
      spreadsheetId,
      range: `${comillas(HOJA_SEG)}!A1:H1`,
      valueInputOption: "RAW",
      requestBody: { values: [ENCABEZADO] },
    },
    TIMEOUT
  );
}

async function guardar(spreadsheetId, { id, estado, comentario, version }, usuario) {
  const { casos, seguimiento, haySeg } = await leerPlanilla(spreadsheetId);
  const caso = casos.find((c) => c.id === id);
  if (!caso) throw new HttpError(404, "pendientes/not-pending");
  // Otra persona lo cambió desde que se cargó la pantalla: no se pisa.
  if (caso.version !== version) throw new HttpError(409, "pendientes/conflict");
  if (!haySeg) await crearHojaSeguimiento(spreadsheetId);

  const actualizado = ahora();
  // RAW: un comentario que empiece con "=" queda como texto y nunca se ejecuta como fórmula.
  const requestBody = { values: [[id, caso.cuil, caso.nombre, caso.estudio, estado, comentario, usuario, actualizado]] };
  const previo = seguimiento.get(id);
  if (previo) {
    await sheets.spreadsheets.values.update(
      {
        spreadsheetId,
        range: `${comillas(HOJA_SEG)}!A${previo.fila}:H${previo.fila}`,
        valueInputOption: "RAW",
        requestBody,
      },
      TIMEOUT
    );
  } else {
    await sheets.spreadsheets.values.append(
      {
        spreadsheetId,
        range: `${comillas(HOJA_SEG)}!A1:H1`,
        valueInputOption: "RAW",
        insertDataOption: "INSERT_ROWS",
        requestBody,
      },
      TIMEOUT
    );
  }
  return { id, estado, comentario, usuario, actualizado, version: hash(estado, comentario, usuario, actualizado) };
}

// Nunca loguear el error completo de Google: err.config trae el token de acceso.
function responderError(res, err) {
  if (err instanceof HttpError) return res.status(err.status).json({ code: err.publicCode });
  const status = Number(err?.status || err?.response?.status || err?.code) || 0;
  console.error("Pendientes:", status || "-", String(err?.message || "").slice(0, 200));
  if (status === 403) return res.status(502).json({ code: "pendientes/no-access" });
  if (status === 404) return res.status(502).json({ code: "pendientes/sheet-not-found" });
  if (status === 429) return res.status(429).json({ code: "rate-limit" });
  return res.status(502).json({ code: "pendientes/unavailable" });
}

// Nombres de las planillas, para el selector. Si una no se puede leer, igual aparece en la lista.
const nombres = new Map();
async function nombreDe(clave, spreadsheetId, n) {
  if (!nombres.has(clave)) {
    try {
      const { data } = await sheets.spreadsheets.get({ spreadsheetId, fields: "properties.title" }, TIMEOUT);
      nombres.set(clave, String(data.properties?.title || `Planilla ${n}`).slice(0, 120));
    } catch {
      return `Planilla ${n}`;
    }
  }
  return nombres.get(clave);
}

// Devuelve el ID real solo si la clave está en la lista. Sin clave: la primera.
function resolverPlanilla(clave) {
  if (clave === undefined) return [...PLANILLAS.values()][0];
  const sheetId = typeof clave === "string" ? PLANILLAS.get(clave) : undefined;
  if (!sheetId) throw new HttpError(400, "request/invalid");
  return sheetId;
}

// GET /api/pendientes/planillas
pendientesRouter.get("/planillas", async (req, res) => {
  const lista = [...PLANILLAS].map(async ([id, sheetId], i) => ({ id, nombre: await nombreDe(id, sheetId, i + 1) }));
  res.json({ planillas: await Promise.all(lista) });
});

// GET /api/pendientes?planilla=clave
pendientesRouter.get("/", async (req, res) => {
  try {
    const { casos } = await leerPlanilla(resolverPlanilla(req.query.planilla));
    res.json({ estados: ESTADOS, casos });
  } catch (err) {
    responderError(res, err);
  }
});

// POST /api/pendientes/seguimiento   { planilla, id, estado, comentario, version }
pendientesRouter.post("/seguimiento", checkOrigin, jsonChico, async (req, res) => {
  const { planilla, id, estado, comentario, version } = req.body || {};
  if (
    typeof planilla !== "string" ||
    typeof id !== "string" || !id || id.length > 500 ||
    !ESTADOS.includes(estado) ||
    typeof comentario !== "string" || comentario.length > MAX_COMENTARIO ||
    typeof version !== "string" || version.length > 64
  ) {
    return res.status(400).json({ code: "request/invalid" });
  }
  // El usuario sale del token verificado, nunca del body.
  const usuario = String(req.user?.email || req.user?.uid || "Sin identificar").slice(0, 200);
  try {
    const sheetId = resolverPlanilla(planilla);
    res.json(await enCola(() => guardar(sheetId, { id, estado, comentario: comentario.trim(), version }, usuario)));
  } catch (err) {
    responderError(res, err);
  }
});

module.exports = pendientesRouter;