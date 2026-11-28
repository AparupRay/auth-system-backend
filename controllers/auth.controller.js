import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import userModel from "../src/models/user.model.js";
import config from "../src/config/config.js";
import sessionModel from "../src/models/session.model.js";
import otpModel from "../src/models/otp.model.js";
import { sendEmail } from "../src/services/email.service.js";
import { generateOtp, getOtpHtml } from "../src/utils/utils.js";

const ACCESS_TOKEN_TTL = "15m";
const REFRESH_TOKEN_TTL = "7d";
const REFRESH_TOKEN_MAX_AGE = 7 * 24 * 60 * 60 * 1000;
const OTP_TTL_MS = 10 * 60 * 1000;
const OTP_RESEND_COOLDOWN_MS = 60 * 1000;
const MAX_OTP_ATTEMPTS = 5;
const BCRYPT_ROUNDS = 10;

const refreshCookieOptions = {
  httpOnly: true,
  secure: config.NODE_ENV === "production",
  sameSite: "strict",
  path: "/api/auth",
};

function hashOtp(userId, otp) {
  return createHmac("sha256", config.JWT_SECRET)
    .update(`${userId}:${otp}`)
    .digest("hex");
}

function createAccessToken(user, sessionId) {
  return jwt.sign(
    {
      userId: user._id.toString(),
      username: user.username,
      sessionId: sessionId.toString(),
      tokenType: "access",
      jti: randomUUID(),
    },
    config.JWT_SECRET,
    { algorithm: "HS256", expiresIn: ACCESS_TOKEN_TTL },
  );
}

function verifyRefreshToken(token) {
  try {
    const decoded = jwt.verify(token, config.JWT_SECRET, {
      algorithms: ["HS256"],
    });

    if (
      typeof decoded !== "object" ||
      decoded.tokenType !== "refresh" ||
      typeof decoded.userId !== "string" ||
      typeof decoded.sessionId !== "string"
    ) {
      return null;
    }

    return decoded;
  } catch {
    return null;
  }
}

function setRefreshCookie(res, token) {
  res.cookie("refreshToken", token, {
    ...refreshCookieOptions,
    maxAge: REFRESH_TOKEN_MAX_AGE,
  });
}

function clearRefreshCookie(res) {
  res.clearCookie("refreshToken", refreshCookieOptions);
}

async function createSessionAndTokens(user, req, res) {
  const session = new sessionModel({
    userId: user._id,
    refreshTokenHash: "pending",
    ip: req.ip || "unknown",
    userAgent: req.get("user-agent") || "unknown",
  });

  const refreshToken = jwt.sign(
    {
      userId: user._id.toString(),
      sessionId: session._id.toString(),
      tokenType: "refresh",
      jti: randomUUID(),
    },
    config.JWT_SECRET,
    { algorithm: "HS256", expiresIn: REFRESH_TOKEN_TTL },
  );

  session.refreshTokenHash = await bcrypt.hash(
    refreshToken,
    BCRYPT_ROUNDS,
  );
  await session.save();

  setRefreshCookie(res, refreshToken);

  return {
    accessToken: createAccessToken(user, session._id),
  };
}

async function sendVerificationOtp(user, enforceCooldown = false) {
  const now = new Date();
  const currentRecord = await otpModel.findOne({ userId: user._id });

  if (
    enforceCooldown &&
    currentRecord?.lastSentAt &&
    now.getTime() - currentRecord.lastSentAt.getTime() < OTP_RESEND_COOLDOWN_MS
  ) {
    return false;
  }

  const otp = generateOtp();
  const filter = currentRecord
    ? { _id: currentRecord._id, lastSentAt: currentRecord.lastSentAt }
    : { userId: user._id };
  let otpRecord;

  try {
    otpRecord = await otpModel.findOneAndUpdate(
      filter,
      {
        $set: {
          email: user.email,
          userId: user._id,
          otpHash: hashOtp(user._id, otp),
          expiresAt: new Date(now.getTime() + OTP_TTL_MS),
          lastSentAt: now,
          attempts: 0,
        },
      },
      {
        new: true,
        upsert: !currentRecord,
        runValidators: true,
      },
    );
  } catch (error) {
    if (enforceCooldown && error.code === 11000) {
      return false;
    }
    throw error;
  }

  if (!otpRecord) {
    return false;
  }

  try {
    await sendEmail(
      user.email,
      "Verify your email address",
      `Your verification code is ${otp}. It expires in 10 minutes.`,
      getOtpHtml(otp),
    );
  } catch (error) {
    await otpModel.deleteOne({ _id: otpRecord._id });
    console.error("Could not send verification email:", error);
    const deliveryError = new Error("Could not send verification email");
    deliveryError.code = "EMAIL_DELIVERY_FAILED";
    throw deliveryError;
  }

  return true;
}

async function getActiveRefreshSession(token) {
  const decoded = verifyRefreshToken(token);
  if (!decoded) {
    return null;
  }

  const [user, session] = await Promise.all([
    userModel.findById(decoded.userId),
    sessionModel.findOne({
      _id: decoded.sessionId,
      userId: decoded.userId,
      revoked: false,
    }),
  ]);

  if (!user || !user.verified || !session) {
    return null;
  }

  const tokenMatches = await bcrypt.compare(token, session.refreshTokenHash);
  if (!tokenMatches) {
    return null;
  }

  return { decoded, session, user };
}

export async function register(req, res) {
  const { username, email, password } = req.body || {};

  if (
    typeof username !== "string" ||
    !username.trim() ||
    typeof email !== "string" ||
    !email.trim() ||
    typeof password !== "string" ||
    password.length < 8
  ) {
    return res.status(400).json({
      message: "Username, email, and a password of at least 8 characters are required",
    });
  }

  const normalizedUsername = username.trim();
  const normalizedEmail = email.trim().toLowerCase();

  try {
    const existingUser = await userModel.findOne({
      $or: [{ username: normalizedUsername }, { email: normalizedEmail }],
    });

    if (existingUser) {
      return res.status(409).json({ message: "Username or email is already in use" });
    }

    const user = new userModel({
      username: normalizedUsername,
      email: normalizedEmail,
      password: await bcrypt.hash(password, BCRYPT_ROUNDS),
    });
    await user.save();

    try {
      await sendVerificationOtp(user);
    } catch (error) {
      if (error.code === "EMAIL_DELIVERY_FAILED") {
        return res.status(502).json({
          message: "Account created, but the verification email could not be sent. Request a new code.",
        });
      }
      throw error;
    }

    return res.status(201).json({
      message: "Registration successful. Check your email for a verification code.",
      user: {
        username: user.username,
        email: user.email,
        verified: user.verified,
      },
    });
  } catch (error) {
    if (error.code === 11000) {
      return res.status(409).json({ message: "Username or email is already in use" });
    }
    console.error("Registration failed:", error);
    return res.status(500).json({ message: "Could not register user" });
  }
}

export async function resendVerification(req, res) {
  const email =
    typeof req.body?.email === "string" ? req.body.email.trim().toLowerCase() : "";

  if (!email) {
    return res.status(400).json({ message: "Email is required" });
  }

  try {
    const user = await userModel.findOne({ email });
    if (!user || user.verified) {
      return res.status(202).json({
        message: "If the account needs verification, a code will be sent.",
      });
    }

    await sendVerificationOtp(user, true);
    return res.status(202).json({
      message: "If the account needs verification, a code will be sent.",
    });
  } catch (error) {
    if (error.code === "EMAIL_DELIVERY_FAILED") {
      return res.status(502).json({ message: "Could not send verification email" });
    }
    console.error("Resending verification email failed:", error);
    return res.status(500).json({ message: "Could not process verification request" });
  }
}

export async function verifyEmail(req, res) {
  const email =
    typeof req.body?.email === "string" ? req.body.email.trim().toLowerCase() : "";
  const otp = typeof req.body?.otp === "string" ? req.body.otp.trim() : "";

  if (!email || !/^\d{6}$/.test(otp)) {
    return res.status(400).json({ message: "A valid email and 6-digit code are required" });
  }

  try {
    const user = await userModel.findOne({ email });
    if (!user || user.verified) {
      return res.status(400).json({ message: "Invalid or expired verification code" });
    }

    const otpRecord = await otpModel.findOne({ userId: user._id });
    const now = new Date();
    if (
      !otpRecord ||
      otpRecord.expiresAt <= now ||
      otpRecord.attempts >= MAX_OTP_ATTEMPTS
    ) {
      if (otpRecord) {
        await otpModel.deleteOne({ _id: otpRecord._id });
      }
      return res.status(400).json({ message: "Invalid or expired verification code" });
    }

    const expectedHash = Buffer.from(hashOtp(user._id, otp), "hex");
    const storedHash = Buffer.from(otpRecord.otpHash, "hex");
    const validOtp =
      expectedHash.length === storedHash.length &&
      timingSafeEqual(expectedHash, storedHash);

    if (!validOtp) {
      const updatedRecord = await otpModel.findOneAndUpdate(
        { _id: otpRecord._id, attempts: otpRecord.attempts },
        { $inc: { attempts: 1 } },
        { new: true },
      );

      if (updatedRecord?.attempts >= MAX_OTP_ATTEMPTS) {
        await otpModel.deleteOne({ _id: updatedRecord._id });
      }

      return res.status(400).json({ message: "Invalid or expired verification code" });
    }

    const consumedOtp = await otpModel.findOneAndDelete({
      _id: otpRecord._id,
      otpHash: otpRecord.otpHash,
      expiresAt: { $gt: now },
      attempts: { $lt: MAX_OTP_ATTEMPTS },
    });

    if (!consumedOtp) {
      return res.status(400).json({ message: "Invalid or expired verification code" });
    }

    user.verified = true;
    await user.save();

    const { accessToken } = await createSessionAndTokens(user, req, res);
    return res.status(200).json({
      message: "Email verified successfully",
      user: { username: user.username, email: user.email, verified: user.verified },
      accessToken,
    });
  } catch (error) {
    console.error("Email verification failed:", error);
    return res.status(500).json({ message: "Could not verify email" });
  }
}

export async function login(req, res) {
  const { username, password } = req.body || {};

  if (typeof username !== "string" || typeof password !== "string") {
    return res.status(400).json({ message: "Username and password are required" });
  }

  try {
    const user = await userModel.findOne({ username: username.trim() });
    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(401).json({ message: "Invalid username or password" });
    }

    if (!user.verified) {
      return res.status(403).json({ message: "Verify your email before logging in" });
    }

    const { accessToken } = await createSessionAndTokens(user, req, res);
    return res.status(200).json({
      message: "User logged in successfully",
      user: { username: user.username, email: user.email, verified: user.verified },
      accessToken,
    });
  } catch (error) {
    console.error("Login failed:", error);
    return res.status(500).json({ message: "Could not log in" });
  }
}

export async function getMe(req, res) {
  return res.status(200).json({
    message: "User found",
    user: {
      username: req.user.username,
      email: req.user.email,
      verified: req.user.verified,
    },
  });
}

export async function refreshToken(req, res) {
  const token = req.cookies?.refreshToken;
  if (!token) {
    return res.status(401).json({ message: "Refresh token is required" });
  }

  try {
    const activeSession = await getActiveRefreshSession(token);
    if (!activeSession) {
      clearRefreshCookie(res);
      return res.status(401).json({ message: "Invalid or revoked refresh token" });
    }

    const { decoded, session, user } = activeSession;
    const newRefreshToken = jwt.sign(
      {
        userId: user._id.toString(),
        sessionId: session._id.toString(),
        tokenType: "refresh",
        jti: randomUUID(),
      },
      config.JWT_SECRET,
      { algorithm: "HS256", expiresIn: REFRESH_TOKEN_TTL },
    );
    const newRefreshTokenHash = await bcrypt.hash(
      newRefreshToken,
      BCRYPT_ROUNDS,
    );

    const rotatedSession = await sessionModel.findOneAndUpdate(
      {
        _id: decoded.sessionId,
        userId: decoded.userId,
        refreshTokenHash: session.refreshTokenHash,
        revoked: false,
      },
      { $set: { refreshTokenHash: newRefreshTokenHash } },
      { new: true },
    );

    if (!rotatedSession) {
      clearRefreshCookie(res);
      return res.status(401).json({ message: "Refresh token has already been used" });
    }

    setRefreshCookie(res, newRefreshToken);
    return res.status(200).json({
      message: "Access token refreshed successfully",
      accessToken: createAccessToken(user, session._id),
    });
  } catch (error) {
    console.error("Refreshing token failed:", error);
    return res.status(500).json({ message: "Could not refresh access token" });
  }
}

export async function logout(req, res) {
  const token = req.cookies?.refreshToken;
  clearRefreshCookie(res);

  if (!token) {
    return res.status(204).end();
  }

  try {
    const activeSession = await getActiveRefreshSession(token);
    if (activeSession) {
      await sessionModel.updateOne(
        {
          _id: activeSession.session._id,
          refreshTokenHash: activeSession.session.refreshTokenHash,
          revoked: false,
        },
        { $set: { revoked: true } },
      );
    }
    return res.status(204).end();
  } catch (error) {
    console.error("Logout failed:", error);
    return res.status(500).json({ message: "Could not log out" });
  }
}

export async function logoutAll(req, res) {
  const token = req.cookies?.refreshToken;
  if (!token) {
    clearRefreshCookie(res);
    return res.status(401).json({ message: "Refresh token is required" });
  }

  try {
    const activeSession = await getActiveRefreshSession(token);
    if (!activeSession) {
      clearRefreshCookie(res);
      return res.status(401).json({ message: "Invalid or revoked refresh token" });
    }

    await sessionModel.updateMany(
      { userId: activeSession.user._id, revoked: false },
      { $set: { revoked: true } },
    );
    clearRefreshCookie(res);
    return res.status(200).json({ message: "Logged out from all sessions" });
  } catch (error) {
    console.error("Logging out all sessions failed:", error);
    return res.status(500).json({ message: "Could not log out all sessions" });
  }
}
