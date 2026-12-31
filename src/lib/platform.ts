const agent = navigator.userAgent

/** The system this copy of Sentinel runs on. The interface is part of the program, so its web view knows. */
export const SYSTEM: 'Windows' | 'macOS' | 'Linux' = /Mac OS X/.test(agent) ? 'macOS' : /X11|Linux/.test(agent) && !/jsdom/.test(agent) ? 'Linux' : 'Windows'

/** Sentinel changes startup, services, firewall rules and software only on Windows. Elsewhere it shows them. */
export const WINDOWS = SYSTEM === 'Windows'

/** Where the list of newer software versions comes from. */
export const PACKAGES = { Windows: 'Windows Package Manager', macOS: 'Homebrew', Linux: 'Your package manager' }[SYSTEM]
