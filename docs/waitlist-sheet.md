# Waitlist to a Google Sheet

Render's free plan has no persistent disk, so a file of sign-ups would be lost
on every restart. Instead the server posts each sign-up to a Google Apps Script
web app, which appends a row to a Sheet. It's free and needs no extra account.

1. Create a Google Sheet named `pqc-checker waitlist`. In row 1 put the headers
   `at`, `email`, `company`, `host`.
2. In the Sheet, open **Extensions > Apps Script**, replace the code with the
   script below, and paste the `WAITLIST_WEBHOOK_TOKEN` value from Render into
   `TOKEN`.
3. **Deploy > New deployment**, type **Web app**, Execute as **Me**, Who has
   access **Anyone**. Authorize it, then copy the web app URL (ends in `/exec`).
4. In Render, set `WAITLIST_WEBHOOK` to that URL and save. Render redeploys.

```js
const TOKEN = "paste WAITLIST_WEBHOOK_TOKEN here";

function doPost(e) {
  const d = JSON.parse(e.postData.contents);
  if (d.token !== TOKEN) {
    return ContentService.createTextOutput("forbidden");
  }
  SpreadsheetApp.getActiveSpreadsheet().getSheets()[0]
    .appendRow([d.at, d.email, d.company, d.host]);
  return ContentService.createTextOutput("ok");
}
```

The server also appends each sign-up to `LEADS_FILE` as a short-lived backup.
If the webhook fails or the token doesn't match, the visitor sees an error and
can try again, and the Render log shows `waitlist webhook: ...`.
