// icesub - provider.js
// Every digital service lives here. A service stays `enabled: false` (shown as "Soon" in the app)
// until you connect a real provider. Nothing is ever shown as successful without provider confirmation.
//
// HOW TO ACTIVATE A SERVICE (after you send the provider documentation):
//   1. Fill in the `price()` rule if the price comes from the provider (plans, TV bouquets).
//   2. Write the provider call inside `run()` for that service.
//   3. Set `enabled: true`.
//   4. Add the provider keys as secrets:  npx wrangler secret put PROVIDER_DATA_KEY
//
// run() must return: { status: 'success' | 'pending' | 'failed', ref: '<provider reference>', message: '' }
//   success = provider confirmed delivery      -> customer is charged
//   failed  = provider clearly rejected        -> Main Wallet is refunded automatically
//   pending = provider has not answered yet    -> stays pending, never refunded automatically (check with admin)

const NETWORKS = ['MTN', 'Telecel', 'AT'];
const phone = { k: 'phone', l: 'Recipient phone number', t: 'tel' };
const amount = { k: 'amount', l: 'Amount (GH₵)', t: 'number' };

export const SERVICES = {
  data:        { name: 'Data Bundle',  icon: '🌐', enabled: false, fields: [{ k: 'network', l: 'Network', o: NETWORKS }, phone, { k: 'plan', l: 'Data plan (from provider)' }] },
  airtime:     { name: 'Airtime',      icon: '📱', enabled: false, fields: [{ k: 'network', l: 'Network', o: NETWORKS }, phone, amount] },
  electricity: { name: 'Electricity',  icon: '⚡', enabled: false, fields: [{ k: 'provider', l: 'Provider', o: ['ECG', 'NEDCo'] }, { k: 'meter', l: 'Meter number' }, amount] },
  water:       { name: 'Water Bills',  icon: '💧', enabled: false, fields: [{ k: 'account', l: 'Account number' }, amount] },
  tv:          { name: 'DStv / GOtv',  icon: '📺', enabled: false, fields: [{ k: 'provider', l: 'Provider', o: ['DStv', 'GOtv', 'StarTimes'] }, { k: 'card', l: 'Smartcard / IUC number' }, { k: 'plan', l: 'Package' }] },
  education:   { name: 'Education',    icon: '🎓', enabled: false, fields: [{ k: 'product', l: 'Product' }] },
  sms:         { name: 'Bulk SMS',     icon: '✉️', enabled: false, fields: [{ k: 'sender', l: 'Sender ID' }, { k: 'to', l: 'Recipients (comma separated)' }, { k: 'message', l: 'Message' }] },
};

// Returns the price to charge in PESEWAS (GH₵ 1 = 100). Add your margin here.
export async function price(env, service, p) {
  // Services where the customer types the amount:
  if (['airtime', 'electricity', 'water'].includes(service)) return Math.round(+p.amount * 100);
  // data / tv / education / sms: look up the plan price from your provider (or a table) and add margin.
  // Example: return plans[p.plan].cost + margin;
  return 0;
}

// Calls the provider. Add one `case` per service when you get the documentation.
export async function run(env, service, p, ref) {
  switch (service) {
    // case 'airtime': {
    //   const r = await fetch('https://PROVIDER_URL/airtime', {
    //     method: 'POST',
    //     headers: { Authorization: 'Bearer ' + env.PROVIDER_AIRTIME_KEY, 'content-type': 'application/json' },
    //     body: JSON.stringify({ network: p.network, phone: p.phone, amount: p.amount, reference: ref }),
    //   }).then(r => r.json());
    //   return { status: r.success ? 'success' : 'failed', ref: r.id, message: r.message };
    // }
    default:
      return { status: 'failed', message: 'Service not connected' };
  }
}
