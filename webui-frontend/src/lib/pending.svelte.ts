// What the login form has to hand on to the page after it.
//
// The not-entitled page (design §7.8) opens with "you signed in as …", and the
// backend has no session for that person to ask — `admind` issued no token. So
// the one thing it needs travels here, in memory, for as long as the tab
// lives: the name that was typed, and nothing else. Never the password.

export const pending = $state({ username: "" });
