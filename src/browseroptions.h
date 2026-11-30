#pragma once

#include <QString>

// What KeePassXC's browser settings say about one entry, from its group
// (inherited up to the root) and from the entry itself: the custom data
// keys BrowserHideEntry, BrowserRestrictKey, BrowserOmitWww,
// BrowserOnlyHttpAuth, BrowserNotHttpAuth and BrowserSkipAutoSubmit.
// Only KeePass databases carry them; elsewhere every entry has the defaults.
struct BrowserEntryOptions {
    bool hidden = false;        // never offered to the browser
    QString restrictKey;        // only to the browser associated under this id
    bool omitWww = false;       // the entry's "www." is ignored when matching
    bool onlyHttpAuth = false;  // offered for HTTP authentication only
    bool notHttpAuth = false;   // never offered for HTTP authentication
    QString skipAutoSubmit;     // "true" or "false" when set; empty otherwise
};
