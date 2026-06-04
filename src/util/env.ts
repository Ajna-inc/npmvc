/**
 * CI environment detection for provenance credentials.
 */
export function detectBuilder(): { kind: 'local' | 'github-actions' | 'gitlab-ci' | 'circleci' | 'other'; runId?: string } {
  if (process.env.GITHUB_ACTIONS === 'true') {
    return { kind: 'github-actions', runId: process.env.GITHUB_RUN_ID };
  }
  if (process.env.GITLAB_CI === 'true') {
    return { kind: 'gitlab-ci', runId: process.env.CI_JOB_ID };
  }
  if (process.env.CIRCLECI === 'true') {
    return { kind: 'circleci', runId: process.env.CIRCLE_WORKFLOW_ID };
  }
  if (process.env.CI === 'true') return { kind: 'other', runId: undefined };
  return { kind: 'local' };
}

export function toolchainSnapshot(): Record<string, string> {
  return {
    node: process.versions.node,
    npm: process.env.npm_config_user_agent?.match(/npm\/([^ ]+)/)?.[1] ?? 'unknown',
  };
}
