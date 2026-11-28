import { Router } from "express";
import * as authController from "../controllers/auth.controller.js";
import { requireVerifiedAuth } from "../src/middleware/auth.middleware.js";

const authRouter = Router();

/**
 * POST /api/auth/register
 * @desc Register a new user
 * @access Public
 */
authRouter.post("/register", authController.register);

/**
 * POST /api/auth/login
 * @desc Login user
 * @access Public
 */
authRouter.post("/login", authController.login);

/**
 * GET /api/auth/getme
 * @desc Get my info
 * @access Authenticated
 */
authRouter.get("/getme", requireVerifiedAuth, authController.getMe);

/**
 * POST /api/auth/refresh-token
 * @desc Refresh access token
 * @access Public
 */
authRouter.post("/refresh-token", authController.refreshToken);

/**
 * POST /api/auth/logout
 * @desc Logout user
 * @access Public
 */
authRouter.post("/logout", authController.logout);

/**
 * POST /api/auth/logout-all
 * @desc Logout user from all sessions
 * @access Public
 */
authRouter.post("/logout-all", authController.logoutAll);

/**
 * POST /api/auth/verify-email
 * @desc Verify user email
 * @access Public
 */
authRouter.post("/verify-email", authController.verifyEmail);

/**
 * POST /api/auth/resend-verification
 * @desc Resend an email verification code
 * @access Public
 */
authRouter.post("/resend-verification", authController.resendVerification);

export default authRouter;
