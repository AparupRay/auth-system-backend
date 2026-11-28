import { randomInt } from "node:crypto";

export function generateOtp() {
  return randomInt(100000, 1000000).toString();
}

// Any style or html meta data is required ? or that is enough to send the email with the otp code ?
// The function `getOtpHtml` generates an HTML string that contains the OTP code. It is used to create a visually appealing email content that can be sent to users for verification purposes. The HTML includes a heading, a paragraph displaying the OTP code, and a message instructing the user to use the code for verification. This enhances the user experience by providing a clear and formatted email rather than plain text.
// where is meta data required in the html ?
// Meta data in HTML is typically included in the `<head>` section of an HTML document. It can include elements such as `<meta charset="UTF-8">` for character encoding, `<meta name="viewport" content="width=device-width, initial-scale=1.0">` for responsive design, and other meta tags for SEO and social media sharing. However, for simple email content like an OTP code, including meta data is not strictly necessary. The focus should be on clear and concise content that conveys the OTP code effectively to the user.
// css styling to show properly in mail clients ?
// When sending HTML emails, it's important to use inline CSS styles to ensure proper rendering across different email clients. Many email clients have limited support for external stylesheets or certain CSS properties. Here are some tips for styling HTML emails:
export function getOtpHtml(otp) {
  return `
    <!DOCTYPE html>
    <html lang="en">
      <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Your Verification Code</title>
      </head>
      <body style="margin: 0; padding: 0; background-color: #f4f6f8; font-family: Arial, Helvetica, sans-serif;">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background-color: #f4f6f8;">
          <tr>
            <td align="center" style="padding: 40px 16px;">
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="max-width: 600px; background-color: #ffffff; border-radius: 8px;">
                <tr>
                  <td style="padding: 32px 24px; text-align: center;">
                    <h1 style="margin: 0 0 16px; color: #1f2937; font-size: 24px; line-height: 32px;">Verify your account</h1>
                    <p style="margin: 0 0 24px; color: #4b5563; font-size: 16px; line-height: 24px;">Use the verification code below to complete your request:</p>
                    <div style="display: inline-block; margin: 0 0 24px; padding: 16px 24px; background-color: #eef4ff; border: 1px solid #dbe7ff; border-radius: 8px; color: #1d4ed8; font-size: 32px; font-weight: bold; line-height: 40px; letter-spacing: 8px;">${otp}</div>
                    <p style="margin: 0; color: #6b7280; font-size: 14px; line-height: 20px;">This code expires in 10 minutes. If you did not request it, you can safely ignore this email.</p>
                  </td>
                </tr>
              </table>
            </td>
          </tr>
        </table>
      </body>
    </html>
  `;
}
