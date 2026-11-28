# Scam Check

Paste a suspicious text, email, or link. Scam Check gives a 0–100 risk score, a verdict, the warning signs it found, where each link really goes, and what to do next. It also has an "Already clicked or paid?" guide, a daily scam-or-real quiz with a streak, recent-check history, and automatic light and dark mode.

**Privacy:** everything runs in your browser. Messages are never sent anywhere. History and quiz progress are saved only on your own device. The only exception is the optional AI second opinion, which is OFF unless you set it up (see `extras/docs/AI-SETUP.md`).

**Limits (please read):** Scam Check looks for known warning signs. It cannot see who really sent a message and cannot check websites against live scam lists. It can miss clever scams and can flag honest messages. A clean result does not prove a message is safe.

## Files
- `index.html` – the page
- `style.css` – the look
- `engine.js` – the scam detector (the brain)
- `app.js` – buttons, history, quiz
- `config.js` – settings (AI is off by default)
- `extras/` – optional: tests, the AI helper, and the AI setup guide. The website does not need this folder.

## Publish it on GitHub Pages (about 10 minutes, no coding)
1. Unzip the download. You get a folder called `scam-check`.
2. Sign in at github.com (free account).
3. Click the **+** at the top right, then **New repository**. Name it exactly `scam-check`, choose **Public**, leave the other boxes empty, click **Create repository**.
4. On the next page click **uploading an existing file**.
5. Open the unzipped folder. Select the files directly inside it (`index.html`, `style.css`, `engine.js`, `app.js`, `config.js`, `README.md`) and drag them onto the page. On a phone, tap **choose your files** and pick them all. The `extras` folder is optional; on a computer you can drag it in too.
6. Wait for the uploads to finish, scroll down, and click **Commit changes**.
7. Click **Settings** (top of the repository), then **Pages** in the left menu. Under **Build and deployment**, set Source to **Deploy from a branch**, Branch to **main** and **/ (root)**, then **Save**.
8. Wait 1–2 minutes and refresh. A box appears saying your site is live at `https://YOUR-USERNAME.github.io/scam-check/`.

## Check that it works
Open your address on your phone and on a computer. You should see the navy header and "Is this message a scam?". Tap **Example**: you should get a red "Likely a scam" result. Paste a normal message such as "Dinner at 7?": you should get "No red flags found". Answer the daily quiz and reload the page; your streak should still be there.

If you see a 404 page: wait two minutes, make sure `index.html` is at the top level of the repository (not inside another folder), and that Step 7 was saved.

## Update the website later
- Edit one file: open it on GitHub, click the pencil icon, make your change, click **Commit changes**.
- Replace a file: **Add file**, **Upload files**, upload a file with the same name, **Commit changes**.
- Wait 1–2 minutes, then reload (on a computer press Ctrl+Shift+R or Cmd+Shift+R).

Keep a copy of your original files somewhere, so you can undo a mistake.

## For developers
Open `index.html` through any static server, for example `python3 -m http.server`, then visit `http://localhost:8000/`. Tests need Node 20 or newer: `cd extras && node --test`. A security policy in `index.html` allows scripts only from this site, and allows network calls only to `*.workers.dev` for the optional AI feature. If you host the AI helper elsewhere, add its address to the `connect-src` part of that policy.
