import { createRequire } from 'node:module';
import path from 'node:path';

export function peerDependency(name, checkout, ...directories) {
    for (const directory of directories) {
        const require = createRequire(path.join(checkout, directory, 'package.json'));
        let entry;
        try {
            entry = require.resolve(name);
        } catch (error) {
            if (error.code !== 'MODULE_NOT_FOUND') throw error;
            continue;
        }
        return require(entry);
    }
    throw new Error(`Cannot find ${name} in ${checkout}. Run pnpm install in the moq-web checkout.`);
}
