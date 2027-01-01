/** Extra strings of the home page, next to the `dashboard` namespace of the shell catalog. */
export const homeMessages = {
  home: {
    demo: 'Demo',
    summaryReceived: 'Summary received {time}',
    sizesReceived: 'Repository list received {time}',
    refresh: 'Refresh overview',
    refreshFailed: 'Refresh failed. The last available summary is shown.',
    storageFailed: 'Storage sizes are unavailable. Showing repository counts by format.',
    createToken: 'Create a token',
    usageOf: 'Usage of {name}',
    usedNoQuota: 'used, no quota',
    failedTasks: 'Failed task runs',
    openTasks: 'Open the tasks',
    viewAudit: 'View audit log',
    widgetFailed: 'This part could not be loaded. The server log names the cause.',
    widgetsFailed: 'Some parts of this page could not be loaded.',
  },
} as const
