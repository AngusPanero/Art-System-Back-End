require("dotenv").config()
const express = require("express")
const cors = require("cors")
const { urlencoded } = require("body-parser")
const cookieParser = require("cookie-parser")
const dbConnection = require("./config/mongoose")
const authRouter = require("./routes/authRouter")
const firebaseRouter = require("./routes/firebaseRouter")
const googleAuthRouter = require("./routes/googleAuth")
const pendientesRouter = require("./routes/pendientes")
const driveRouter = require("./routes/drive")
const meetingRouter = require("./routes/meetings")
const { statusRoute, maintenanceGuard } = require("./middleware/maintenance")

const app = express()
const PORT = process.env.PORT
const esProduccion = process.env.NODE_ENV === "production"

app.set('trust proxy', 1); // Para el Rate Limiter

dbConnection()

const cleanOrigin = (value) =>
    String(value || "").trim().replace(/^(["'])(.*)\1$/, "$2").trim().replace(/\/+$/, "")

const withAndWithoutWww = (origin) => {
    try {
        const url = new URL(origin)
        const host = url.hostname.startsWith("www.") ? url.hostname.slice(4) : `www.${url.hostname}`
        return [origin, `${url.protocol}//${host}${url.port ? `:${url.port}` : ""}`]
    } catch {
        return [origin]
    }
}

const ALLOWED_ORIGINS = [...new Set([
    cleanOrigin(process.env.API_BACKEND_URL),
    cleanOrigin(process.env.BACKEND_RENDER_URL),
    ...withAndWithoutWww(cleanOrigin(process.env.FRONT_END)),
    cleanOrigin(process.env.FRONT_END_WWW),
    // localhost solo fuera de producción
    esProduccion ? "" : cleanOrigin(process.env.LOCAL_HOST),
].filter((origin) => /^https?:\/\/[^/\s]+$/.test(origin)))]

console.log("🌐 CORS habilitado para:", ALLOWED_ORIGINS.join(" · ") || "(ninguno: revisá FRONT_END)")

app.use(cors({
    origin: ALLOWED_ORIGINS,
    methods: [ "GET", "POST", "PUT", "PATCH", "DELETE" ],
    credentials: true,
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With']
}))

/*ART SYSTEM: Drive va antes del express.json global (trae su propio límite por ruta, 10 MB para guardar un Word)*/
app.use("/api/google/drive", cookieParser(), driveRouter)

app.use(express.json({
    limit: "100kb",
    verify: (req, _res, buf) => { if (req.url.startsWith("/device/")) req.rawBody = Buffer.from(buf) },
}))

app.use(urlencoded({ extended: true, limit: "100kb" }))

app.use(cookieParser())

app.get("/api/status", statusRoute)
app.use(maintenanceGuard)

app.use(authRouter)
app.use(firebaseRouter)

/*ART SYSTEM*/
app.use("/api/google/meetings", meetingRouter);
app.use("/api/google", googleAuthRouter);
app.use("/api/pendientes", pendientesRouter)

app.use((req, res) => {
    res.status(404).json({ code: "NOT_FOUND" })
})

app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server listening🟢`)
})