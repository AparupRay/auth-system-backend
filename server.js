import app from "./src/app.js";
import connectDB from "./src/config/database.js";

try {
  await connectDB();
  app.listen(3000, () => {
    console.log("Server is running on port 3000");
  });
} catch (error) {
  console.error("Could not start server:", error);
  process.exitCode = 1;
}

/**
 * How the application fits together
The request path is Express app → auth router → controller → database or email service. The intended account flow is:

Register: POST /api/auth/register validates the submitted username, email, and password, hashes the password, and saves the user as unverified. It generates an OTP, stores an HMAC hash with a 10-minute expiry, then emails the code.
Verify: POST /api/auth/verify-email checks the submitted code’s expiry and attempt count, compares its hash, and consumes the code once. On success, it marks the user verified, creates a session, returns an access token, and sets a refresh-token cookie.
Use protected routes: The client sends the access token as Authorization: Bearer …. The auth middleware checks the token, verified account, and active session before the handler runs.
Refresh or log out: POST /api/auth/refresh-token validates the refresh cookie and its stored hash, then rotates the refresh token. Logout revokes the current session; logout-all revokes every session for that user.
Login follows the same session/token creation path as verification, but refuses users who have not verified their email. Currently, /getme is the only protected data endpoint; apply the middleware to any future data routes.

What each project file does
server.js is the entry point. It connects to MongoDB first and starts listening only after that succeeds.
src/app.js configures Express middleware: JSON request parsing, request logging, cookie parsing, and mounting the auth router.
routes/auth.routes.js maps HTTP methods and paths to auth handlers. It also puts authentication middleware on /getme.
controllers/auth.controller.js implements registration, OTP sending/resending/verification, login, token refresh, logout, and logout-all. It also creates sessions and tokens.
src/middleware/auth.middleware.js verifies access tokens and checks that the associated user is verified and the session is not revoked. Use it for protected endpoints.
src/models/user.model.js defines the user record: username, email, password hash, and verification state.
src/models/otp.model.js stores the OTP hash, user/email, expiry, resend time, and failed-attempt count. Its indexes enforce one active OTP per user and allow expired records to be cleaned up.
src/models/session.model.js stores a user’s session, hashed refresh token request IP/user agent, and revocation state.
src/services/email.service.js configures Nodemailer with Gmail OAuth2 and sends email.
src/utils/utils.js generates cryptographically random six-digit OTPs and builds the email HTML.
src/config/config.js loads environment variables and checks that required MongoDB, JWT, and Gmail settings exist.
src/config/database.js opens the Mongoose connection using the configured MongoDB URI.
package.json declares dependencies and scripts. Its test script is still a placeholder, not a test suite.
package-lock.json locks dependency versions so installs are reproducible.
.env is intended for local secrets and environment-specific values; I did not inspect its contents.
node_modules contains installed third-party packages, not application source.

Client and deployment notes
Send the OTP in the POST body. Send the access token in the Authorization header for protected requests, and include credentials for refresh/logout requests so the browser sends the refresh cookie. The cookie is scoped to /api/auth and uses SameSite: strict; if your frontend is on a different site, you’ll need to configure CORS and cookie settings appropriately.

One important repository hygiene issue remains: .env is tracked, and there is no .gitignore. Stop tracking it, add it to .gitignore, and rotate any credentials that may have been pushed.
 */
