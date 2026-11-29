import { links } from '../../links.mjs';

// schema.org description of keylatch, for the home and download pages.
export const softwareJsonLd = {
  '@context': 'https://schema.org',
  '@type': 'SoftwareApplication',
  name: 'keylatch',
  description:
    'keylatch keeps API keys in 1Password or Bitwarden and gives AI coding agents short-lived session tokens through a local gateway.',
  applicationCategory: 'DeveloperApplication',
  operatingSystem: 'macOS, Windows, Linux',
  license: links.license,
  downloadUrl: links.releases,
  sameAs: [links.repo],
  isAccessibleForFree: true,
  offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
};
