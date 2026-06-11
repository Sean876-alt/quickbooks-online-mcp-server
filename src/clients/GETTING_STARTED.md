## Setup

1. Install dependencies:
```bash
npm install
```

2. Create a `.env` file in the root directory with the following variables:
```env
QUICKBOOKS_CLIENT_ID=your_client_id
QUICKBOOKS_CLIENT_SECRET=your_client_secret
QUICKBOOKS_ENVIRONMENT=production # or sandbox
```

3. Get your Client ID and Client Secret:
   - Go to the [Intuit Developer Portal](https://developer.intuit.com/)
   - Create a new app or select an existing one
   - Get the Client ID and Client Secret from the app's keys section
   - Add `https://pcwuemzhlrbevgjuncee.supabase.co/functions/v1/qbo-callback` to the app's Redirect URIs for managed-agent mode. Use a separately registered localhost URI only if you explicitly enable local-dev mode.

Managed-agent auth defaults to the Supabase callback above. Local-dev mode is explicit and only appropriate when a localhost redirect has been separately registered.
