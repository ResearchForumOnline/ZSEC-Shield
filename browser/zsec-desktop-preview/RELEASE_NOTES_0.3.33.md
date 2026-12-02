# ZSEC Browser 0.3.33

## Address bar and tab stability

The address suggestions open under the address bar while the page and tab strip
keep their size. Background history updates preserve the highlighted suggestion.
The tab strip paints in one buffered pass and the window title tracks the
selected tab.

## Gmail and ChatGPT compatibility

ZSEC Browser Shields 0.5.4 adds site-scoped rules for Gmail service and attachment
requests, ChatGPT authentication assets, and secure ChatGPT WebSocket traffic.
The browser keeps the original query on reviewed Gmail, ChatGPT, and sign-in
destinations. Tracker filtering, certificate checks, and High-Risk mode still
apply.

## Hard reload

Use **Ctrl+Shift+R** or **Hard reload this page** in the browser menu to fetch the
page without using its browser HTTP cache. Cookies and sign-in data are retained.

## Find and duplicate tabs

Press **Ctrl+Shift+A** to find an open tab by its page title or site. Use the
arrow keys and **Enter** to switch to it. Choose **Duplicate this tab** in the
browser menu to open the same address in a separate tab.
