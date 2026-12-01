# ZSEC Browser 0.3.31

## Microphone access

In Standard mode, start a voice message on Telegram Web or request a microphone
on another HTTPS site. ZSEC shows the requesting site in a Windows dialog.
Select **Yes** to allow the current request. Windows controls device access.
Open the ZSEC menu and select **Windows microphone settings** if the site
reports that the microphone is unavailable after approval.

Microphone requests from background tabs and cross-origin content are blocked.
High-Risk mode blocks microphone requests. Approvals are scoped to a request.

## Address suggestions

Press **Ctrl+L** to see recent addresses. Type part of a site, path or page
title to narrow the list. Select a result with the mouse or use **Up** and
**Down**, then **Enter**. **Esc** returns to the current page address.

With local history enabled, the browser keeps the address you entered when a
site redirects and the navigation succeeds. Clearing history removes those
suggestions. Bookmarks can still appear when history is off or cleared.
