import { readFileSync } from 'node:fs';
import { centerBuildConfig } from '../../scripts/lib/center-profile.mjs';
import { macosBuildConfig } from '../../scripts/lib/desktop-signing.mjs';

// Public package metadata stays readable by release and resource tooling.
const config = JSON.parse(readFileSync(new URL('./desktop.json', import.meta.url), 'utf8'));

// ARION_BETA=1 builds a side-by-side "Arion Beta.app" with its own bundle ID,
// URL scheme and disabled official updater so it can run next to official Arion.
function betaBuildConfig(base: typeof config, env = process.env) {
  if (env.ARION_BETA !== '1') return base;
  const { updates: _updates, ...rest } = base;
  return {
    ...rest,
    name: 'Arion Beta',
    identifier: 'si.astrafoundry.arion.beta',
    urlSchemes: ['arion-beta'],
  };
}

export default ({ command }) => macosBuildConfig(betaBuildConfig(centerBuildConfig(config)), { command });
