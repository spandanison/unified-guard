/**
 * Curated database of high-target brands for impersonation, typosquatting,
 * homograph, and fake-login detection.
 */
export const BRAND_DATABASE = [
  {
    id: 'google',
    name: 'Google',
    domains: ['google.com', 'accounts.google.com', 'gmail.com', 'youtube.com', 'googleapis.com', 'googleusercontent.com'],
    keywords: ['google', 'gmail', 'sign in to google', 'google account', 'google workspace', 'google drive'],
    category: 'Identity & Cloud',
    themeColor: '#4285f4'
  },
  {
    id: 'microsoft',
    name: 'Microsoft',
    domains: ['microsoft.com', 'login.microsoftonline.com', 'live.com', 'outlook.com', 'office.com', 'microsoftonline.com', 'azure.com', 'sharepoint.com', 'bing.com'],
    keywords: ['microsoft', 'office 365', 'microsoft 365', 'outlook', 'onedrive', 'azure', 'windows security'],
    category: 'Identity & Enterprise',
    themeColor: '#00a4ef'
  },
  {
    id: 'apple',
    name: 'Apple',
    domains: ['apple.com', 'icloud.com', 'appleid.apple.com', 'itunes.com'],
    keywords: ['apple id', 'icloud', 'find my iphone', 'apple support', 'app store', 'macbook'],
    category: 'Identity & Devices',
    themeColor: '#1d1d1f'
  },
  {
    id: 'meta',
    name: 'Facebook / Meta',
    domains: ['facebook.com', 'fb.com', 'meta.com', 'instagram.com', 'whatsapp.com', 'messenger.com'],
    keywords: ['facebook', 'meta business', 'instagram', 'whatsapp', 'verify your facebook'],
    category: 'Social Media',
    themeColor: '#1877f2'
  },
  {
    id: 'amazon',
    name: 'Amazon',
    domains: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.in', 'amazon.ca', 'aws.amazon.com', 'primevideo.com'],
    keywords: ['amazon', 'prime', 'aws', 'amazon order', 'amazon account locked'],
    category: 'E-Commerce & Cloud',
    themeColor: '#ff9900'
  },
  {
    id: 'paypal',
    name: 'PayPal',
    domains: ['paypal.com', 'paypalobjects.com', 'venmo.com'],
    keywords: ['paypal', 'paypal account', 'unusual activity paypal', 'venmo'],
    category: 'Payments',
    themeColor: '#003087'
  },
  {
    id: 'netflix',
    name: 'Netflix',
    domains: ['netflix.com'],
    keywords: ['netflix', 'update payment netflix', 'netflix membership'],
    category: 'Streaming',
    themeColor: '#e50914'
  },
  {
    id: 'stripe',
    name: 'Stripe',
    domains: ['stripe.com', 'checkout.stripe.com'],
    keywords: ['stripe', 'stripe dashboard'],
    category: 'Payments',
    themeColor: '#635bff'
  },
  {
    id: 'github',
    name: 'GitHub',
    domains: ['github.com', 'githubusercontent.com', 'github.io'],
    keywords: ['github', 'sign in to github'],
    category: 'Developer Platform',
    themeColor: '#24292f'
  },
  {
    id: 'linkedin',
    name: 'LinkedIn',
    domains: ['linkedin.com', 'licdn.com'],
    keywords: ['linkedin', 'sign in to linkedin'],
    category: 'Social & Career',
    themeColor: '#0a66c2'
  },
  {
    id: 'twitter',
    name: 'X / Twitter',
    domains: ['x.com', 'twitter.com', 't.co'],
    keywords: ['twitter', 'x.com', 'verify your x account'],
    category: 'Social Media',
    themeColor: '#000000'
  },
  {
    id: 'discord',
    name: 'Discord',
    domains: ['discord.com', 'discordapp.com', 'discord.gg'],
    keywords: ['discord', 'discord nitro', 'free nitro', 'steam discord'],
    category: 'Messaging',
    themeColor: '#5865f2'
  },
  {
    id: 'steam',
    name: 'Steam',
    domains: ['steampowered.com', 'steamcommunity.com'],
    keywords: ['steam', 'steam guard', 'steam trade', 'free cs2', 'free skins'],
    category: 'Gaming',
    themeColor: '#1b2838'
  },
  {
    id: 'coinbase',
    name: 'Coinbase',
    domains: ['coinbase.com', 'pro.coinbase.com'],
    keywords: ['coinbase', 'coinbase wallet', 'seed phrase'],
    category: 'Cryptocurrency',
    themeColor: '#0052ff'
  },
  {
    id: 'binance',
    name: 'Binance',
    domains: ['binance.com', 'binance.us'],
    keywords: ['binance', 'bnb', 'binance smart chain'],
    category: 'Cryptocurrency',
    themeColor: '#f3ba2f'
  },
  {
    id: 'metamask',
    name: 'MetaMask',
    domains: ['metamask.io'],
    keywords: ['metamask', 'secret recovery phrase', 'restore wallet', 'unlock metamask'],
    category: 'Crypto Wallet',
    themeColor: '#e2761b'
  },
  {
    id: 'ledger',
    name: 'Ledger',
    domains: ['ledger.com'],
    keywords: ['ledger live', 'ledger hardware wallet', '24-word recovery'],
    category: 'Crypto Wallet',
    themeColor: '#000000'
  },
  {
    id: 'chase',
    name: 'Chase Bank',
    domains: ['chase.com'],
    keywords: ['chase', 'jpmorgan chase', 'chase online banking'],
    category: 'Banking',
    themeColor: '#117aca'
  },
  {
    id: 'bankofamerica',
    name: 'Bank of America',
    domains: ['bankofamerica.com', 'bofa.com'],
    keywords: ['bank of america', 'bofa'],
    category: 'Banking',
    themeColor: '#012169'
  },
  {
    id: 'wellsfargo',
    name: 'Wells Fargo',
    domains: ['wellsfargo.com'],
    keywords: ['wells fargo'],
    category: 'Banking',
    themeColor: '#d71e28'
  },
  {
    id: 'citibank',
    name: 'Citibank',
    domains: ['citi.com', 'citibank.com'],
    keywords: ['citibank', 'citi online'],
    category: 'Banking',
    themeColor: '#003b70'
  },
  {
    id: 'dhl',
    name: 'DHL / Delivery',
    domains: ['dhl.com', 'fedex.com', 'ups.com', 'usps.com'],
    keywords: ['dhl', 'fedex', 'ups', 'usps', 'package held', 'delivery fee', 'redelivery'],
    category: 'Logistics',
    themeColor: '#ffcc00'
  },
  {
    id: 'irs',
    name: 'IRS / Government Tax',
    domains: ['irs.gov', 'gov.uk', 'usa.gov', 'ssa.gov'],
    keywords: ['internal revenue service', 'irs tax refund', 'tax rebate', 'social security administration', 'gov.uk verify'],
    category: 'Government',
    themeColor: '#005ea2'
  },
  {
    id: 'adobe',
    name: 'Adobe',
    domains: ['adobe.com', 'acrobat.com', 'documentcloud.adobe.com'],
    keywords: ['adobe', 'acrobat', 'shared pdf document', 'adobe sign'],
    category: 'Software & Docs',
    themeColor: '#ff0000'
  },
  {
    id: 'dropbox',
    name: 'Dropbox',
    domains: ['dropbox.com', 'dropboxstatic.com'],
    keywords: ['dropbox', 'shared a file with you'],
    category: 'Cloud Storage',
    themeColor: '#0061ff'
  },
  {
    id: 'openai',
    name: 'OpenAI',
    domains: ['openai.com', 'chatgpt.com'],
    keywords: ['openai', 'chatgpt', 'gpt-5', 'free chatgpt plus'],
    category: 'AI Services',
    themeColor: '#10a37f'
  }
];

export const TRUSTED_HIGH_REPUTATION_DOMAINS = new Set([
  'google.com', 'github.com', 'microsoft.com', 'apple.com', 'amazon.com',
  'wikipedia.org', 'mozilla.org', 'cloudflare.com', 'stackoverflow.com',
  'reddit.com', 'linkedin.com', 'paypal.com', 'stripe.com', 'netflix.com',
  'youtube.com', 'openai.com', 'chatgpt.com', 'anthropic.com', 'bbc.com',
  'reuters.com', 'nytimes.com', 'mit.edu', 'stanford.edu', 'harvard.edu',
  'nih.gov', 'cdc.gov', 'usa.gov', 'irs.gov', 'cisa.gov', 'nist.gov',
  'gov.uk', 'who.int', 'w3.org', 'ietf.org', 'npmjs.com', 'pypi.org',
  'developer.mozilla.org', 'docs.google.com', 'outlook.com', 'live.com',
  'dropbox.com', 'adobe.com', 'cloudflarestatus.com', 'duckduckgo.com',
  'brave.com', 'proton.me', 'bitwarden.com', '1password.com', 'coinbase.com',
  'binance.com', 'metamask.io', 'ledger.com', 'ethereum.org', 'bitcoin.org'
]);
