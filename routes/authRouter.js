// Express y Router
const express = require("express")
const authRouter = express.Router()
// Firebase
const auth = require("../config/firebase")
// Models
const Audit = require("../models/AuditSchema")
const SecurityIncident = require("../models/SecurityIncidentSchema")
// Middlewares
const loginLimiter = require("../middleware/rateLimitMiddleware")
const checkBanned = require("../middleware/checkBanned")
const verifyToken = require("../middleware/authMiddleware")
const adminMiddleware = require("../middleware/adminMiddleware")

// Axios
const axios = require("axios")
// Clave de firma del admin (mismo hash scrypt + pepper que el panel)
const { verifyPin } = require("../utils/signPin")
// Solo las funciones del mail para recuperar la contraseña. Las rutas de contactRouter no se montan en index.js.
const { sendPasswordResetEmail, isFirebaseLimit, pickLanguage } = require("./contactRouter")

const esProduccion = (process.env.NODE_ENV === 'production');

// ─── Bloqueo temporal por intentos fallidos ───────────────────────────────────
// Antes: 5 intentos fallidos = ban permanente, y lo disparaba el navegador con
// /login-failed. Cualquiera podía banear al admin mandando su email 5 veces.
// Ahora: todo se cuenta en el servidor y son 15 minutos de bloqueo, sin ban.
const MAX_FAILED_ATTEMPTS = 5;
const LOCK_MINUTES        = 15;
const LOCK_MS             = LOCK_MINUTES * 60 * 1000;

// ─── Clave de firma en el login del admin (segundo factor) ───────────────────
// Se pide recién DESPUÉS de una contraseña correcta: así el servidor nunca le
// dice a alguien que no la sabe si una cuenta es admin.
// Los fallos se cuentan por email y aparte de la firma del panel (AdminSignGuard),
// para que nadie pueda bloquear las firmas del panel desde la página pública.
const MAX_PIN_ATTEMPTS = 5;
const PIN_LOCK_MINUTES = 15;
const PIN_LOCK_MS      = PIN_LOCK_MINUTES * 60 * 1000;

// ─── Cookie de sesión ─────────────────────────────────────────────────────────
const COOKIE_BASE = esProduccion
    ? { httpOnly: true, sameSite: "lax",  secure: true, domain: process.env.COOKIE_DOMAIN, path: "/" }
    : { httpOnly: true, sameSite: "none", secure: true, path: "/" };

// ─── Helpers ──────────────────────────────────────────────────────────────────
// IP real del cliente. cf-connecting-ip y x-forwarded-for los puede inventar
// cualquiera: solo se cree en Cloudflare si el back está detrás de su proxy.
// Si no, req.ip (con trust proxy 1, Render ya deja la IP real ahí).
const TRUST_CF = String(process.env.BEHIND_CLOUDFLARE || "").trim() === "true";
const getClientIp = (req) => {
    const cfIp = TRUST_CF ? req.headers["cf-connecting-ip"] : null;
    if (cfIp) return String(cfIp);
    return req.ip || null;
};

const normalizeEmail = (value) =>
    typeof value === "string" ? value.trim().toLowerCase() : "";

const isValidEmail = (email) =>
    !!email && email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);

// Objeto de usuario propio — nunca mandar el token decodificado entero
const toUserPayload = (decoded) => ({
    uid:           decoded.uid,
    email:         decoded.email || null,
    emailVerified: decoded.email_verified === true,
    admin:         decoded.admin === true,
});

// Devuelve los minutos que faltan si el email está bloqueado, o 0 si no
const getLockMinutesLeft = (failedDoc, now) => {
    if (!failedDoc || (failedDoc.attempts || 0) < MAX_FAILED_ATTEMPTS) return 0;
    const lastAt = failedDoc.lastAttemptAt ? new Date(failedDoc.lastAttemptAt).getTime() : 0;
    const left = LOCK_MS - (now - lastAt);
    return left > 0 ? Math.ceil(left / 60000) : 0;
};

// ¿Existe una cuenta con ese email en Firebase?
async function emailExistsInFirebase(email) {
    try {
        await auth.getUserByEmail(email);
        return true;
    } catch (err) {
        if (err.code === "auth/user-not-found") return false;
        throw err;
    }
}

// ── Intentos de clave en el login (por email, atómicos) ──────────────────────
async function pinLockMinutesLeft(email) {
    const doc = await Audit.findOne({ email, event: "login-pin-failed" }).lean();
    if (!doc || (doc.attempts || 0) < MAX_PIN_ATTEMPTS || !doc.lastAttemptAt) return 0;
    const left = PIN_LOCK_MS - (Date.now() - new Date(doc.lastAttemptAt).getTime());
    return left > 0 ? Math.ceil(left / 60000) : 0;
}

async function registerPinFailure(req, email) {
    const now = new Date();
    // Si el último fallo fue hace más de 15 min, el contador arranca de cero
    await Audit.updateOne(
        { email, event: "login-pin-failed", lastAttemptAt: { $lt: new Date(now.getTime() - PIN_LOCK_MS) } },
        { $set: { attempts: 0 } }
    );
    // $inc es atómico: pedidos en paralelo no se saltean el límite
    const doc = await Audit.findOneAndUpdate(
        { email, event: "login-pin-failed" },
        { $inc: { attempts: 1 }, $set: { lastAttemptAt: now, ip: getClientIp(req), userAgent: String(req.headers["user-agent"] || "").slice(0, 500) } },
        { upsert: true, returnDocument: "after" }
    );
    if (doc.attempts === MAX_PIN_ATTEMPTS) {
        console.warn(`🔒 ADMIN_PIN_LOCKED // email=${email} ip=${getClientIp(req)} por ${PIN_LOCK_MINUTES} min`);
    }
    return doc.attempts;
}

async function resetPinFailures(email) {
    await Audit.updateOne({ email, event: "login-pin-failed" }, { $set: { attempts: 0, lastAttemptAt: null } });
}

// Verifica la clave de un admin (ya con la contraseña correcta).
// Devuelve null si está bien, o la respuesta de error ya enviada.
async function checkAdminPin(req, res, email, pin) {
    const lockLeft = await pinLockMinutesLeft(email);
    if (lockLeft > 0) {
        return res.status(429).json({ code: "auth/pin-locked", retryAfterMinutes: lockLeft });
    }

    // Contraseña correcta pero todavía sin clave: se le pide (no cuenta como error)
    if (pin === undefined || pin === null || pin === "") {
        return res.status(401).json({ code: "auth/pin-required" });
    }

    let ok = false;
    try {
        ok = await verifyPin(typeof pin === "string" ? pin : "");
    } catch (error) {
        console.error(esProduccion ? "Clave de firma sin configurar 🔴" : `Clave de firma sin configurar 🔴 ${error}`);
        return res.status(500).json({ code: "auth/pin-not-configured" });
    }
    if (ok) return null;

    const attempts = await registerPinFailure(req, email);
    if (attempts >= MAX_PIN_ATTEMPTS) {
        return res.status(429).json({ code: "auth/pin-locked", retryAfterMinutes: PIN_LOCK_MINUTES });
    }
    return res.status(401).json({ code: "auth/pin-invalid", attemptsLeft: MAX_PIN_ATTEMPTS - attempts });
}

// Sin registro: las cuentas las crea el dueño desde Firebase. No agregar una ruta pública que cree usuarios.

// Suma un intento fallido y responde. La usan la contraseña incorrecta y las cuentas
// que no son admin, para que las dos respuestas sean idénticas.
async function rejectLogin(res, email, now) {
    try {
        // Si el último intento fue hace más de 15 min, el contador arranca de cero
        const prev = await Audit.findOne({ email, event: "login-failed" }).lean();
        const prevLast = prev?.lastAttemptAt ? new Date(prev.lastAttemptAt).getTime() : 0;
        const expired = !prev || now - prevLast >= LOCK_MS;

        const attempt = await Audit.findOneAndUpdate(
            { email, event: "login-failed" },
            expired
                ? { $set: { attempts: 1, lastAttemptAt: now } }
                : { $inc: { attempts: 1 }, $set: { lastAttemptAt: now } },
            { upsert: true, returnDocument: "after" }
        );

        if (attempt.attempts >= MAX_FAILED_ATTEMPTS) {
            return res.status(429).json({ code: "auth/too-many-attempts", retryAfterMinutes: LOCK_MINUTES });
        }
        return res.status(401).json({
            code: "auth/invalid-credential",
            attemptsLeft: MAX_FAILED_ATTEMPTS - attempt.attempts,
        });
    } catch (dbError) {
        console.error(esProduccion ? "Audit login-failed error 🔴" : `Audit login-failed error 🔴 ${dbError}`);
        return res.status(401).json({ code: "auth/invalid-credential" });
    }
}

// ─── POST /login ──────────────────────────────────────────────────────────────
authRouter.post("/login", loginLimiter, async (req, res) => {
    const email    = normalizeEmail(req.body?.email)
    const password = typeof req.body?.password === "string" ? req.body.password : ""
    const now      = Date.now()

    if (!isValidEmail(email) || !password) {
        return res.status(401).json({ code: "auth/invalid-credential" });
    }

    try {
        // 0. Bloqueo vigente: ni se consulta a Firebase (frena la fuerza bruta)
        const failed = await Audit.findOne({ email, event: "login-failed" }).lean();
        const lockLeft = getLockMinutesLeft(failed, now);
        if (lockLeft > 0) {
            return res.status(429).json({ code: "auth/too-many-attempts", retryAfterMinutes: lockLeft });
        }

        // 0.5 Control: email no registrado. Se responde antes de contar
        //     intentos, así un email inexistente no acumula bloqueos.
        if (!(await emailExistsInFirebase(email))) {
            return res.status(404).json({
                code: "auth/user-not-found",
                message: "No existe ninguna cuenta registrada con ese email.",
            });
        }

        // 1. Validar credenciales contra la API de Firebase Auth
        const firebaseResponse = await axios.post(
            `https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${process.env.FIREBASE_API_KEY}`,
            { email, password, returnSecureToken: true }
        );

        const { idToken, localId: uid } = firebaseResponse.data;

        // 2. Verificar el token obtenido y obtener claims
        const decoded = await auth.verifyIdToken(idToken);

        // 3. Solo entra el admin. Cualquier otra cuenta recibe la misma respuesta que
        //    una contraseña incorrecta: no se delata que la contraseña era correcta.
        if (decoded.admin !== true) return rejectLogin(res, email, now);

        // 3.5 Control de Baneo
        if (decoded.banned === true) {
            return res.status(403).json({ code: "auth/user-banned", message: "User is banned" });
        }

        // 4. Segundo factor. La contraseña ya es correcta; sin la clave de firma
        //    no se setea la cookie ni se devuelve el usuario.
        const pinError = await checkAdminPin(req, res, email, req.body?.pin);
        if (pinError) return pinError;

        // 5. Limpiar intentos fallidos y auditar
        await Audit.findOneAndUpdate(
            { email, event: "login-failed" },
            { $set: { attempts: 0, lastAttemptAt: null } }
        );
        await resetPinFailures(email);

        await Audit.create({
            uid: uid,
            email: decoded.email,
            event: "login",
            ip: getClientIp(req),
            userAgent: req.headers["user-agent"]
        });

        // 6. Cookie httpOnly (el token NO viaja en el body: el JS no lo puede leer)
        res.cookie("idToken", idToken, { ...COOKIE_BASE, maxAge: 60 * 60 * 1000 });

        const user = toUserPayload(decoded);
        return res.status(200).json({ user, isAdmin: user.admin });

    } catch (error) {
        const errorCode = error.response?.data?.error?.message?.split(" ")[0];

        const loginErrors = ["INVALID_PASSWORD", "EMAIL_NOT_FOUND", "INVALID_LOGIN_CREDENTIALS", "USER_DISABLED"];
        if (loginErrors.includes(errorCode)) {
            return rejectLogin(res, email, now);
        }

        // Firebase también frena por su cuenta cuando detecta abuso
        if (errorCode === "TOO_MANY_ATTEMPTS_TRY_LATER") {
            return res.status(429).json({ code: "auth/too-many-attempts", retryAfterMinutes: LOCK_MINUTES });
        }

        console.error(esProduccion ? "Login Error" : "Login Error:", errorCode || error.message);
        return res.status(500).json({ message: "Internal Server Error" });
    }
});

// ─── POST /logout ─────────────────────────────────────────────────────────────
// El token se lee de la cookie (antes venía en el body desde el SDK de Firebase)
authRouter.post("/logout", async (req, res) => {
    const idToken = req.cookies?.idToken
    try {
        if (idToken) {
            const decoded = await auth.verifyIdToken(idToken)
            await Audit.create({
                uid: decoded.uid,
                email: decoded.email,
                event: "logout",
                ip: getClientIp(req),
                userAgent: req.headers["user-agent"]
            })
        }
        res.clearCookie("idToken", COOKIE_BASE);
        return res.status(200).json({ message: "Logout audited! 🟢" })
    } catch (error) {
        console.error(esProduccion ? `Logout fallback! 🔴` : `Logout fallback! 🔴 ${error}`);
        // 200 igual: la cookie se borra aunque el token ya no sirva
        res.clearCookie("idToken", COOKIE_BASE);
        return res.status(200).json({ message: "Logout fallback! 🟡" });
    }
})

// ─── POST /reset-password ─────────────────────────────────────────────────────
// El link lo genera Firebase (Admin SDK) y sale por SMTP con la plantilla de DeepDev.
// Responde SIEMPRE lo mismo, exista o no el email: no sirve para averiguar cuentas.
authRouter.post("/reset-password", loginLimiter, async (req, res) => {
    const email = normalizeEmail(req.body?.email);
    if (!isValidEmail(email)) {
        return res.status(400).json({ code: "auth/invalid-email" });
    }

    const genericOk = { ok: true };

    try {
        // Baneados y cuentas deshabilitadas no reciben link (la respuesta es la misma)
        const userRecord = await auth.getUserByEmail(email);
        if (userRecord.disabled || userRecord.customClaims?.banned === true) {
            return res.status(200).json(genericOk);
        }

        await sendPasswordResetEmail(email, pickLanguage(req.body?.language));
        return res.status(200).json(genericOk);
    } catch (error) {
        if (error?.code === "auth/user-not-found") {
            return res.status(200).json(genericOk);
        }
        if (isFirebaseLimit(error)) {
            return res.status(429).json({ code: "auth/too-many-requests" });
        }
        console.error("Error sending password reset 🔴", error?.code, error?.responseCode, esProduccion ? "" : error?.message);
        return res.status(500).json({ code: "auth/reset-failed" });
    }
});

// ─── POST /admin/ban-user ─────────────────────────────────────────────────────
authRouter.post("/admin/ban-user", adminMiddleware, async (req, res) => {
    const email = normalizeEmail(req.body?.email)
    if (!isValidEmail(email)) {
        return res.status(400).json({ message: "Email is required to ban a user! 🔴" })
    }
    try {
        const user = await auth.getUserByEmail(email)
        const currentClaims = user.customClaims || {}

        if (user.uid === req.user.uid) {
            return res.status(403).json({ message: "No podés banear tu propia cuenta. 🔴" })
        }
        if (currentClaims.admin === true) {
            return res.status(403).json({ message: "No se pueden banear cuentas admin. 🔴" })
        }

        // Merge: setCustomUserClaims REEMPLAZA todo el objeto. Sin el spread
        // se borrarían el resto de las claims del usuario.
        await auth.setCustomUserClaims(user.uid, {
            ...currentClaims,
            banned: true,
            bannedAt: Date.now(),
            bannedReason: "Banned directly by admin."
        })
        await auth.revokeRefreshTokens(user.uid) // Corta sus sesiones al instante

        await Audit.create({
            uid: user.uid,
            email: user.email,
            event: "forced_logout",
            ip: getClientIp(req),
            metadata: { action: "ban", by: req.user.email || req.user.uid }
        }).catch(() => {});

        return res.status(200).json({ message: "User banned successfully! 🟢" })
    } catch (error) {
        if (error?.code === "auth/user-not-found") {
            return res.status(404).json({ message: "User not found! 🔴" })
        }
        console.error(esProduccion ? `Error banning user 🔴` : `Error banning user 🔴 ${error}`);
        return res.status(500).json({ message: "Error banning user! 🔴" });
    }
})

// ─── POST /unban-user ─────────────────────────────────────────────────────────
authRouter.post("/unban-user", adminMiddleware, async (req, res) => {
    const { uid } = req.body || {}
    if (typeof uid !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(uid)) {
        return res.status(400).json({ message: "User UID is required! 🔴" })
    }
    try {
        const user = await auth.getUser(uid)

        // Quita solo los datos del ban y conserva el resto de las claims
        const { banned, bannedAt, bannedReason, ...restClaims } = user.customClaims || {};
        await auth.setCustomUserClaims(uid, { ...restClaims, banned: false })
        await auth.revokeRefreshTokens(uid)

        // Reseteo intentos fallidos (se guardan por email)
        await Audit.findOneAndUpdate(
            { email: normalizeEmail(user.email), event: "login-failed" },
            { $set: { attempts: 0, lastAttemptAt: null } }
        )
        await Audit.create({
            uid,
            email: user.email,
            event: "forced_logout",
            ip: getClientIp(req),
            metadata: { action: "unban", by: req.user.email || req.user.uid }
        });
        return res.status(200).json({ message: "User unbanned successfully! 🟢" });

    } catch (error) {
        if (error?.code === "auth/user-not-found") {
            return res.status(404).json({ message: "User not found! 🔴" })
        }
        console.error(esProduccion ? `Error unbanning user! 🔴` : `Error unbanning user! 🔴 ${error}`);
        return res.status(500).json({ message: "Error unbanning user! 🔴" });
    }
})

// ─── GET /check-auth ──────────────────────────────────────────────────────────
// verifyToken ya validó el token (con checkRevoked) y dejó las claims en req.user
authRouter.get("/check-auth", verifyToken, (req, res) => {
    const user = toUserPayload(req.user);
    return res.status(200).json({ authenticated: true, user, isAdmin: user.admin });
});

// ─── GET /me ──────────────────────────────────────────────────────────────────
// Lo usa PrivateRoute para preguntar el rol real al servidor
authRouter.get("/me", verifyToken, checkBanned, (req, res) => {
    res.set("Cache-Control", "no-store");
    return res.status(200).json({ user: toUserPayload(req.user) });
});

// ═══════════════════════════════════════════════════════════════════════════════
//  ZONAS PROTEGIDAS — detección de acceso indebido (Burp)
// ═══════════════════════════════════════════════════════════════════════════════
// Para sumar otra zona en el futuro: agregala acá, creá su ruta abajo y sumala
// a los enum de SecurityIncidentSchema.
const PROTECTED_ZONES = {
    admin: {
        claim:  "admin",
        type:   "unauthorized-admin-access",
        reason: "Unauthorized admin access attempt",
    },
};

// Lo llama cada panel protegido al montar. Si el token firmado NO tiene el rol
// de la zona, alguien llegó al panel manipulando respuestas (Burp): se registra
// el incidente, se banea la cuenta, se revocan sus sesiones y se borra la cookie.
const verifyZoneAccess = (zoneKey) => async (req, res) => {
    const zone    = PROTECTED_ZONES[zoneKey];
    const decoded = req.user;

    // Acceso legítimo (según el token verificado y firmado por Firebase)
    if (decoded[zone.claim] === true && decoded.banned !== true) {
        return res.status(200).json({ ok: true });
    }

    const now = Date.now();
    const str = (v, max = 300) => (v == null ? null : String(v).slice(0, max));

    let userRecord = null;
    try {
        userRecord = await auth.getUser(decoded.uid);
    } catch (err) {
        console.error(esProduccion ? "verify-zone getUser failed 🔴" : `verify-zone getUser failed 🔴 ${err}`);
    }
    const currentClaims = userRecord?.customClaims || {};

    // Caso legítimo: le acaban de dar el rol y su token todavía es el viejo.
    // No es un ataque → no se banea, solo se pide volver a iniciar sesión.
    if (currentClaims[zone.claim] === true && currentClaims.banned !== true) {
        return res.status(409).json({ code: "SESSION_REFRESH_REQUIRED", message: "Volvé a iniciar sesión." });
    }

    // ── Ban (merge: conserva el resto de las claims) ─────────────────────────
    // Nunca se banea automáticamente una cuenta admin.
    let actionTaken = "banned";
    let actionError = null;
    try {
        if (currentClaims.admin === true || decoded.admin === true) {
            actionTaken = "skipped-admin";
        } else if (decoded.banned === true || currentClaims.banned === true) {
            actionTaken = "already-banned";
            await auth.revokeRefreshTokens(decoded.uid);
        } else {
            await auth.setCustomUserClaims(decoded.uid, {
                ...currentClaims,
                banned:       true,
                bannedAt:     now,
                bannedReason: zone.reason,
            });
            await auth.revokeRefreshTokens(decoded.uid);
        }
    } catch (err) {
        actionTaken = "ban-failed";
        actionError = str(err?.message, 500);
        console.error(esProduccion ? "verify-zone ban failed 🔴" : `verify-zone ban failed 🔴 ${err}`);
    }

    // ── Registro del incidente ───────────────────────────────────────────────
    let incidentId = null;
    try {
        const incident = await SecurityIncident.create({
            type:             zone.type,
            zone:             zoneKey,
            uid:              decoded.uid,
            email:            decoded.email || userRecord?.email || null,
            emailVerified:    userRecord?.emailVerified ?? decoded.email_verified ?? null,
            accountCreatedAt: userRecord?.metadata?.creationTime ? new Date(userRecord.metadata.creationTime) : null,
            lastSignInAt:     userRecord?.metadata?.lastSignInTime ? new Date(userRecord.metadata.lastSignInTime) : null,

            ip:             getClientIp(req),
            ipChain:        str(req.headers["x-forwarded-for"]),
            country:        str(req.headers["cf-ipcountry"], 10),
            userAgent:      str(req.headers["user-agent"], 500),
            acceptLanguage: str(req.headers["accept-language"], 200),
            referer:        str(req.headers["referer"], 500),
            origin:         str(req.headers["origin"], 200),

            method:        req.method,
            endpoint:      str(req.originalUrl, 200),
            attemptedPath: str(req.body?.path, 200),
            attemptedTab:  str(req.body?.tab, 50),

            tokenClaims: {
                admin:  decoded.admin === true,
                banned: decoded.banned === true,
            },
            signInProvider: str(decoded.firebase?.sign_in_provider, 50),
            tokenIssuedAt:  decoded.iat ? new Date(decoded.iat * 1000) : null,
            tokenAuthTime:  decoded.auth_time ? new Date(decoded.auth_time * 1000) : null,

            actionTaken,
            actionError,
            detectedAt: new Date(now),
        });
        incidentId = String(incident._id);
    } catch (err) {
        console.error(esProduccion ? "SECURITY_INCIDENT save failed 🔴" : `SECURITY_INCIDENT save failed 🔴 ${err}`);
    }

    // Queda también en la auditoría general
    try {
        await Audit.create({
            uid:       decoded.uid,
            email:     decoded.email,
            event:     "security-threat",
            ip:        getClientIp(req),
            userAgent: req.headers["user-agent"],
            metadata:  { reason: zone.type, incidentId, actionTaken },
        });
    } catch (err) {
        console.error(esProduccion ? "Audit security-threat failed 🔴" : `Audit security-threat failed 🔴 ${err}`);
    }

    console.warn(`🚨 SECURITY_THREAT // ${zone.type} uid=${decoded.uid} email=${decoded.email} ip=${getClientIp(req)} action=${actionTaken}`);

    // ── Cerrar la sesión en el navegador (salvo admin, que no se banea) ──────
    if (actionTaken !== "skipped-admin") {
        res.clearCookie("idToken", COOKIE_BASE);
    }

    return res.status(403).json({
        code:    "SECURITY_THREAT",
        message: "Unauthorized access attempt detected.",
        incidentId,
    });
};

// ─── POST /security/verify-admin-access ──────────────────────── (AdminDashboard)
// Fuera del prefijo /admin a propósito, para que no choque con otros routers.
// zoneEntry: IP bloqueada → 403 · sin sesión válida → strike a la IP · si no,
// pasa a verifyZoneAccess, que banea si la cuenta no es admin.
authRouter.post("/security/verify-admin-access", adminMiddleware.zoneEntry, verifyZoneAccess("admin"));

// ─── POST /security/admin-visit ───────────────────────────────── (PrivateRoute)
// Visita a /admin sin sesión: suma un strike a la IP (10 en 1 h → bloqueo 1 h).
// No lee la cookie, así que nunca banea una cuenta.
authRouter.post("/security/admin-visit", adminMiddleware.zoneVisit);

module.exports = authRouter