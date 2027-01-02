// Everything that differs between this site and the sites of the sister projects. The rest is family/.
import descriptions from './descriptions.mjs';
import { family } from './family/family.mjs';

export default {
  ...family.session, // name, sentence, sign, colours
  repository: 'https://github.com/truvity/session',
  branch: 'master',
  site: 'https://truvity.github.io',
  base: '/session',
  // The picture of a shared link, from this folder. Not needed when public/assets/social.png exists.
  social: '../hack/site/theme/assets/social.png',

  // Where the pages come from (family/scripts/prepare.mjs). Paths are from this folder.
  docs: {
    source: '../docs',
    front: 'README.md', // the page that the front page replaces
    changelog: '../CHANGELOG.md',
    menu: '../docs/.nav.yaml',
    // Not pages of the site: a link to one, and a menu line, goes to GitHub.
    leftOut: ['archive/', 'decisions/', 'spike-*.md'],
    descriptions,
  },

  // Old address -> new address. A forward page keeps the #fragment.
  forwards: { '/how-to/trial/': '/how-to/development/' },

  // The addresses of the site before this one (family/scripts/check-addresses.mjs), and those kept under another name.
  addresses: 'addresses.json',
  addressExceptions: {
    'how-to/trial/#before-you-start_1': 'how-to/trial/#before-you-start-1',
    // The page has a new title (how-to/development.md), and the title's id with it.
    'how-to/trial/#try-session-without-a-cloud-key': 'how-to/development/#run-session-for-development',
  },
};
