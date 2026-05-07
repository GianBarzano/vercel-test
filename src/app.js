const express = require("express");
const jwt = require("jsonwebtoken");

const app = express();

const JWT_SECRET = process.env.JWT_SECRET || "nabrasa-secret";
const VALID_USER = "nabrasadoadrianaadm";
const VALID_PASSWORD = "n@Bras@";
const VALID_TENANT = "nabrasadoadriana";

const stores = {
  [VALID_TENANT]: {
    id: VALID_TENANT,
    nome: "Na Brasa do Adriana",
  },
};

app.use(express.json());

function invalidCredentials(res) {
  return res.status(400).json({
    message: "Usuário ou senha inválidos",
  });
}

function getBearerToken(authorizationHeader) {
  if (!authorizationHeader) {
    return null;
  }

  const [scheme, token] = authorizationHeader.split(" ");

  if (scheme !== "Bearer" || !token) {
    return null;
  }

  return token;
}

function authenticateStoreAccess(req, res, next) {
  const token = getBearerToken(req.headers.authorization);

  if (!token) {
    return res.status(401).json({
      message: "Não autorizado",
    });
  }

  try {
    const payload = jwt.verify(token, JWT_SECRET);

    if (payload.tenant !== req.params.id) {
      return res.status(403).json({
        message: "Acesso negado",
      });
    }

    req.auth = payload;
    return next();
  } catch (error) {
    return res.status(401).json({
      message: "Não autorizado",
    });
  }
}

app.post("/login", (req, res) => {
  const { user, password } = req.body || {};

  if (!user || !password) {
    return invalidCredentials(res);
  }

  if (user !== VALID_USER || password !== VALID_PASSWORD) {
    return invalidCredentials(res);
  }

  const authUser = {
    nome: "Na Brasa",
    usuario: VALID_USER,
    tenant: VALID_TENANT,
  };

  const token = jwt.sign(authUser, JWT_SECRET, {
    expiresIn: "24h",
  });

  return res.json({
    user: authUser,
    token,
  });
});

app.get("/store/:id", authenticateStoreAccess, (req, res) => {
  const store = stores[req.params.id];

  if (!store) {
    return res.status(404).json({
      message: "Loja não encontrada",
    });
  }

  return res.json(store);
});

app.patch("/store/:id", authenticateStoreAccess, (req, res) => {
  const store = stores[req.params.id];

  if (!store) {
    return res.status(404).json({
      message: "Loja não encontrada",
    });
  }

  const { nome } = req.body || {};

  if (!nome || typeof nome !== "string") {
    return res.status(400).json({
      message: "Nome da loja inválido",
    });
  }

  store.nome = nome;

  return res.json(store);
});

module.exports = app;
