import nodemailer from "nodemailer";
import config from "../config/config.js";

const transporter = nodemailer.createTransport({
  service: "gmail",
  auth: {
    type: "OAuth2",
    user: config.GOOGLE_USER,
    clientId: config.GOOGLE_CLIENT_ID,
    clientSecret: config.GOOGLE_CLIENT_SECRET,
    refreshToken: config.GOOGLE_REFRESH_TOKEN,
  },
});

export const sendEmail = async (to, subject, text, html) => {
  return transporter.sendMail({
    from: `"Auth System" <${config.GOOGLE_USER}>`,
    to,
    subject,
    text,
    html,
  });
};
