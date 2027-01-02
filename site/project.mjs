// Everything that differs between this site and the sites of the sister projects. The rest is family/.
import { family } from './family/family.mjs';

export default {
  ...family.session, // name, sentence, sign, colours
  repository: 'https://github.com/truvity/session',
  site: 'https://truvity.github.io',
  base: '/session',

  // Where the pages come from (family/scripts/prepare.mjs). Paths are from this folder.
  docs: {
    source: '../docs',
    front: 'README.md', // the page that the front page replaces
    changelog: '../CHANGELOG.md',
    menu: '../docs/.nav.yaml',
  },

  // Old address -> new address. A forward page keeps the #fragment.
  forwards: { '/how-to/trial/': '/how-to/development/' },

  // Addresses of addresses.json that are kept under another name.
  addressExceptions: { 'how-to/trial/#before-you-start_1': 'how-to/trial/#before-you-start-1' },
};
