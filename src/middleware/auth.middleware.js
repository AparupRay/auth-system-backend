import jwt from "jsonwebtoken";
import config from "../config/config.js";
import sessionModel from "../models/session.model.js";
import userModel from "../models/user.model.js";

export async function requireVerifiedAuth(req, res, next) {
  const authorization = req.headers.authorization;
  const match = typeof authorization === "string"
    ? authorization.match(/^Bearer\s+(\S+)$/i)
    : null;

  if (!match) {
    return res.status(401).json({ message: "Authentication required" });
  }

  let decoded;

  try {
    decoded = jwt.verify(match[1], config.JWT_SECRET, {
      algorithms: ["HS256"],
    });
  } catch {
    return res.status(401).json({ message: "Invalid or expired access token" });
  }

  if (
    typeof decoded !== "object" ||
    decoded.tokenType !== "access" ||
    typeof decoded.userId !== "string" ||
    typeof decoded.sessionId !== "string"
  ) {
    return res.status(401).json({ message: "Invalid access token" });
  }

  try {
    const [user, session] = await Promise.all([
      userModel.findById(decoded.userId),
      sessionModel.findOne({
        _id: decoded.sessionId,
        userId: decoded.userId,
        revoked: false,
      }),
    ]);

    if (!user || !user.verified || !session) {
      return res.status(401).json({ message: "Invalid or revoked session" });
    }

    req.user = user;
    req.session = session;
    return next();
  } catch (error) {
    return next(error);
  }
}
