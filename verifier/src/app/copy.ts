import type { Reason } from "../core/verdict";

export const REASON_COPY: Record<Reason, string> = {
  MALFORMED: "This QR code is not a KVIT certificate, or it is damaged.",
  NO_KEYS: "This phone has no verification data yet. Connect to the internet once to download it.",
  UNKNOWN_KEY: "The certificate was signed with a key the college has not published.",
  UNKNOWN_BATCH: "This certificate belongs to a batch this phone does not know. Connect to the internet to update.",
  KEY_MISMATCH: "The certificate and its batch record name different signing keys.",
  KEY_NOT_TRUSTED: "The signing key is not trusted for this certificate. The college may have withdrawn it.",
  BAD_SIGNATURE: "Signature does not match. The certificate may have been altered.",
  BAD_PROOF: "The batch proof is malformed. The certificate may have been altered.",
  ROOT_MISMATCH: "This certificate is not part of the published batch.",
};
export const VALID_COPY = "Signature and batch proof match the published record.";
export const REVOKED_COPY = "The college has revoked this certificate. Do not accept it as valid.";
export const INVALID_ADVICE = "Do not rely on this certificate. Make sure the whole QR code is in the frame and try again; if it fails again, contact the college.";

export const ERROR_TITLE = {
  CAMERA_DENIED: "Camera is blocked",
  NO_CAMERA: "No camera found",
  NO_CAMERA_API: "This browser cannot use the camera",
  INSECURE_CONTEXT: "The camera needs a secure page",
  NOT_CVP: "That is not a certificate code",
  NO_BUNDLE: "No verification data yet",
  UNSUPPORTED: "This browser is not supported",
} as const;

export const ERROR_COPY = {
  CAMERA_DENIED: "The browser has blocked the camera for this page. Open the site settings for this page (the icon at the left of the address bar), set Camera to Allow, then reload. You can also paste the certificate code instead.",
  NO_CAMERA: "No usable camera was found on this device. You can paste the certificate code instead.",
  NO_CAMERA_API: "This browser cannot open the camera. Use a current version of Brave, Chrome or Safari, or paste the certificate code.",
  INSECURE_CONTEXT: "The camera only works on a secure (https) page. Open this app from its https address.",
  NOT_CVP: "A KVIT certificate code starts with CVP1: and is shown under the QR code on the certificate or sent by the college.",
  NO_BUNDLE: "This phone has no verification data stored yet and cannot download it right now. Connect to the internet once.",
  UNSUPPORTED: "This browser is missing features the verifier needs. Use a current version of Brave, Chrome, Edge, Firefox or Safari.",
} as const;
export type ErrorCode = keyof typeof ERROR_COPY;
