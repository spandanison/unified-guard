/**
 * Curated database of major historical data breaches (sourced from public disclosures).
 * Enables instant offline breach intelligence lookup by domain/company.
 */
export const BREACH_DATABASE = [
  {
    domain: 'adobe.com',
    company: 'Adobe',
    breachDate: '2013-10-04',
    leakedAccounts: 152445165,
    exposedData: ['Email addresses', 'Password hints', 'Encrypted passwords', 'Usernames'],
    severity: 'high',
    summary: 'Exposed 152M accounts due to weak ECB encryption of passwords and plaintext hints.',
    recommendedAction: 'Change password if unchanged since 2013 and enable 2FA.'
  },
  {
    domain: 'linkedin.com',
    company: 'LinkedIn',
    breachDate: '2021-06-22',
    leakedAccounts: 700000000,
    exposedData: ['Email addresses', 'Phone numbers', 'Physical addresses', 'Employment data', 'Social links'],
    severity: 'medium',
    summary: 'Massive scraping incident exposed data from 700M profiles (plus 2012 credential breach of 164M).',
    recommendedAction: 'Watch for targeted phishing and spear-phishing messages; enable 2FA.'
  },
  {
    domain: 'yahoo.com',
    company: 'Yahoo',
    breachDate: '2013-08-01',
    leakedAccounts: 3000000000,
    exposedData: ['Email addresses', 'Passwords (hashed)', 'Security questions', 'Dates of birth', 'Phone numbers'],
    severity: 'critical',
    summary: 'Largest disclosed breach affecting ~3 billion accounts across 2013–2014 incidents.',
    recommendedAction: 'Rotate passwords immediately and remove reused security questions.'
  },
  {
    domain: 'facebook.com',
    company: 'Facebook / Meta',
    breachDate: '2021-04-03',
    leakedAccounts: 533000000,
    exposedData: ['Phone numbers', 'Email addresses', 'Names', 'Locations', 'Biographical data'],
    severity: 'high',
    summary: 'Scraped dataset affecting 533M users across 106 countries published on a hacking forum.',
    recommendedAction: 'Enable 2FA via authenticator app (avoid SMS) and beware smishing texts.'
  },
  {
    domain: 'dropbox.com',
    company: 'Dropbox',
    breachDate: '2012-07-01',
    leakedAccounts: 68648009,
    exposedData: ['Email addresses', 'Passwords (hashed)'],
    severity: 'medium',
    summary: '68M account credentials exposed from a reused employee password.',
    recommendedAction: 'Use a unique password manager entry and enable hardware/app 2FA.'
  },
  {
    domain: 'canva.com',
    company: 'Canva',
    breachDate: '2019-05-24',
    leakedAccounts: 137000000,
    exposedData: ['Email addresses', 'Names', 'Usernames', 'Passwords (bcrypt)', 'Cities'],
    severity: 'medium',
    summary: 'Attacker stole data for 137M Canva users including salted bcrypt hashes.',
    recommendedAction: 'Ensure your Canva password is unique and strong.'
  },
  {
    domain: 'twitter.com',
    company: 'X / Twitter',
    breachDate: '2023-01-04',
    leakedAccounts: 200000000,
    exposedData: ['Email addresses', 'Names', 'Screen names', 'Follower counts'],
    severity: 'medium',
    summary: 'Over 200M records compiled via an API vulnerability disclosed and sold online.',
    recommendedAction: 'Be alert to account takeover phishing emails targeting your handle.'
  },
  {
    domain: 'x.com',
    company: 'X / Twitter',
    breachDate: '2023-01-04',
    leakedAccounts: 200000000,
    exposedData: ['Email addresses', 'Names', 'Screen names', 'Follower counts'],
    severity: 'medium',
    summary: 'Over 200M records compiled via an API vulnerability disclosed and sold online.',
    recommendedAction: 'Be alert to account takeover phishing emails targeting your handle.'
  },
  {
    domain: 'ledger.com',
    company: 'Ledger',
    breachDate: '2020-07-29',
    leakedAccounts: 272000,
    exposedData: ['Email addresses', 'Phone numbers', 'Physical mailing addresses', 'Names'],
    severity: 'high',
    summary: 'E-commerce database leak led to widespread crypto phishing SMS/email campaigns.',
    recommendedAction: 'Never enter your 24-word recovery phrase online; ignore Ledger SMS alerts.'
  },
  {
    domain: 'lastpass.com',
    company: 'LastPass',
    breachDate: '2022-08-12',
    leakedAccounts: 30000000,
    exposedData: ['Encrypted password vaults', 'Website URLs (unencrypted)', 'Customer metadata', 'Billing addresses'],
    severity: 'critical',
    summary: 'Attackers copied encrypted customer vault backups and unencrypted metadata.',
    recommendedAction: 'Rotate all important passwords stored in legacy vaults and use strong master passphrases.'
  },
  {
    domain: 'equifax.com',
    company: 'Equifax',
    breachDate: '2017-09-07',
    leakedAccounts: 147900000,
    exposedData: ['Social Security numbers', 'Dates of birth', 'Addresses', 'Driver license numbers', 'Credit card numbers'],
    severity: 'critical',
    summary: 'Unpatched Apache Struts vulnerability (CVE-2017-5638) exposed sensitive PII of 147M people.',
    recommendedAction: 'Place credit freezes with major bureaus and monitor identity alerts.'
  },
  {
    domain: 'marriott.com',
    company: 'Marriott / Starwood',
    breachDate: '2018-11-30',
    leakedAccounts: 500000000,
    exposedData: ['Names', 'Passport numbers', 'Email addresses', 'Phone numbers', 'Payment cards'],
    severity: 'high',
    summary: 'Multi-year intrusion exposed guest reservation records for up to 500M guests.',
    recommendedAction: 'Monitor payment statements and watch for travel-themed phishing emails.'
  },
  {
    domain: 'moveit',
    company: 'MOVEit Supply Chain',
    breachDate: '2023-05-31',
    leakedAccounts: 60000000,
    exposedData: ['Personal identity records', 'Financial documents', 'Corporate files'],
    severity: 'critical',
    summary: 'Cl0p exploited CVE-2023-34362 across thousands of organizations globally.',
    recommendedAction: 'Review notifications from healthcare, finance, or HR providers.'
  },
  {
    domain: 'ticketmaster.com',
    company: 'Ticketmaster / Live Nation',
    breachDate: '2024-05-27',
    leakedAccounts: 560000000,
    exposedData: ['Names', 'Addresses', 'Email addresses', 'Phone numbers', 'Partial payment card details'],
    severity: 'high',
    summary: 'Snowflake-related credential compromise exposed large customer database.',
    recommendedAction: 'Monitor bank statements and beware fake ticket/refund phishing.'
  },
  {
    domain: '23andme.com',
    company: '23andMe',
    breachDate: '2023-10-06',
    leakedAccounts: 6900000,
    exposedData: ['Names', 'Ancestry/genetic heritage summaries', 'Birth years', 'Geographic locations'],
    severity: 'high',
    summary: 'Credential stuffing exposed sensitive family/ancestry records for 6.9M users.',
    recommendedAction: 'Use unique passwords everywhere and enable multi-factor authentication.'
  },
  {
    domain: 't-mobile.com',
    company: 'T-Mobile',
    breachDate: '2023-01-19',
    leakedAccounts: 37000000,
    exposedData: ['Names', 'Billing addresses', 'Email addresses', 'Phone numbers', 'Account numbers'],
    severity: 'high',
    summary: 'Repeated API/security incidents exposed subscriber account info; high SIM-swap risk.',
    recommendedAction: 'Enable port-out lock / account PIN and use hardware or app-based 2FA.'
  },
  {
    domain: 'att.com',
    company: 'AT&T',
    breachDate: '2024-03-30',
    leakedAccounts: 73000000,
    exposedData: ['Names', 'Addresses', 'Phone numbers', 'Social Security numbers', 'Passcodes'],
    severity: 'critical',
    summary: '73M current and former customers exposed in dark web dump plus 2024 call log incident.',
    recommendedAction: 'Reset account passcode, freeze credit, and monitor for identity theft.'
  },
  {
    domain: 'ebay.com',
    company: 'eBay',
    breachDate: '2014-05-21',
    leakedAccounts: 145000000,
    exposedData: ['Names', 'Encrypted passwords', 'Email addresses', 'Physical addresses', 'Dates of birth'],
    severity: 'high',
    summary: 'Compromised employee credentials exposed database of 145M eBay accounts.',
    recommendedAction: 'Change password if old and enable 2FA.'
  },
  {
    domain: 'twitch.tv',
    company: 'Twitch',
    breachDate: '2021-10-06',
    leakedAccounts: 125000000,
    exposedData: ['Source code', 'Creator payout history', 'Stream keys'],
    severity: 'medium',
    summary: 'Server misconfiguration leaked entire source code repository and creator payout figures.',
    recommendedAction: 'Regenerate stream keys and enable 2FA.'
  },
  {
    domain: 'discord.com',
    company: 'Discord (Third-Party Support)',
    breachDate: '2023-05-12',
    leakedAccounts: 0,
    exposedData: ['Support tickets', 'Email addresses', 'Attachments'],
    severity: 'low',
    summary: 'A third-party support agent account was compromised; core user passwords were not exposed.',
    recommendedAction: 'Stay alert for fake Nitro or support DM phishing.'
  }
];

export function lookupBreachByDomain(domain) {
  if (!domain) return [];
  const d = domain.toLowerCase().replace(/^www\./, '');
  return BREACH_DATABASE.filter(b => d === b.domain || d.endsWith('.' + b.domain));
}
