import express from "express";
import helmet from "helmet";
import session from "express-session";
import csurf from "csurf";
import bodyParser from "body-parser";
import cookieParser from "cookie-parser";
import https from "https";
import fs from "fs";
import dotenv from "dotenv";
import authRoutes from "./routes/auth";
import contactRoutes from "./routes/contacts";
import { publicPem } from "./cryptoUtils";

dotenv.config();

const app = express();

app.use(helmet());
app.use(bodyParser.json({ limit: "200kb" }));
app.use(cookieParser());
app.use(
  session({
    secret: process.env.SESSION_SECRET || "devsecret",
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, secure: true },
  })
);
app.use(csurf());

app.get("/pubkey", (req, res) => res.type("text/plain").send(publicPem));
app.use(authRoutes);
app.use(contactRoutes);

const key = fs.readFileSync("./keys/server.key");
const cert = fs.readFileSync("./keys/server.crt");

const server = https.createServer({ key, cert }, app);

server.listen(process.env.PORT, () => {
  console.log(`🚀 HTTPS server rodando em https://localhost:${process.env.PORT}`);
});
