# Email Malicious Scorer

A Gmail add-on designed to analyze an opened email and show a maliciousness score, a clear verdict, and the reasons behind it.

The current scaffold displays the selected email's subject and sender in the Gmail side panel.

### Running Frontend (Apps Script)

To run the frontend UI directly inside your Gmail inbox, you must deploy the Google Apps Script code to your Google account.

1. **Set up the project**
   - Open [Apps Script](https://script.google.com/), select **New project**, and name it `email-malicious-scorer`.
2. **Add the script**
   - In the editor, replace the starter `Code.gs` with the contents of `frontend/Code.gs`.
3. **Add the manifest**
   - Open **Project Settings** (the gear icon) and enable **"Show 'appsscript.json' manifest file in editor"**.
   - Return to the editor, replace the contents of `appsscript.json` with `frontend/appsscript.json`, and save.
4. **Install a test deployment**
   - Go to **Deploy** → **Test deployments**. Select **Google Workspace Add-on** as the type, then click **Install**.
5. **Grant access in Gmail**
   - Open an email in Gmail and click **Email Risk Scorer** in the right sidebar.
   - Select **Authorize Access**, choose the Google account you used to install the add-on, and click **Allow**. The card will show the email's subject and sender.
