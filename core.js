var ASSET = { low: 0, medium: 1, high: 2, crown: 3 };
var IND = { exfil: 3, lateral: 2, priv_esc: 2, c2: 2, malware: 1, phishing_click: 1, brute_force: 0, policy: 0 };
function score(a) {
  var s = 0, why = [];
  s += ASSET[a.assetCriticality] || 0; why.push('asset: ' + (a.assetCriticality || 'unknown'));
  (a.indicators || []).forEach(function (i) { if (IND[i]) { s += IND[i]; why.push(i.replace('_', ' ') + ' +' + IND[i]); } });
  if (a.accountPrivileged) { s += 2; why.push('privileged account +2'); }
  if (a.confirmed) { s += 1; why.push('confirmed +1'); }
  var sens = (a.dataTypes || []).filter(function (d) { return ['pii', 'phi', 'pci', 'credentials'].indexOf(d) > -1; }).length; if (sens) { s += Math.min(sens, 2); why.push('sensitive data +' + Math.min(sens, 2)); }
  if (a.containment === 'full') { s -= 1; why.push('fully contained -1'); }
  return { score: s, why: why };
}
function tier(s) { return s >= 8 ? 'P1' : s >= 5 ? 'P2' : s >= 3 ? 'P3' : 'P4'; }
function notice(a, t) {
  var facts = [], ind = (a.indicators || []);
  facts.push('We detected ' + (a.summary || 'suspicious activity') + (a.asset ? ' on ' + a.asset : '') + '.');
  facts.push(a.confirmed ? 'Our analysts have confirmed this is a genuine security incident.' : 'We are still validating whether this is a genuine incident.');
  if (ind.indexOf('exfil') > -1) facts.push('There are indications that data may have left the environment. We are working out what.');
  if (ind.indexOf('exfil') < 0 && (a.dataTypes || []).length) facts.push('The affected system holds ' + a.dataTypes.join(', ') + ' data. We have no evidence yet that it was accessed.');
  facts.push(a.containment === 'full' ? 'The activity has been contained.' : a.containment === 'partial' ? 'Containment is under way.' : 'Containment actions have not started yet.');
  return 'Subject: Security incident ' + (a.id || '') + ' (' + t + ')\n\n' + facts.join(' ') + '\n\nWe will update you within ' + (t === 'P1' ? '1 hour' : t === 'P2' ? '4 hours' : 'one business day') + '. Reply to this message with any observations on your side.';
}
function assess(a) { var s = score(a), t = tier(s.score); return { tier: t, score: s.score, why: s.why, escalate: t === 'P1' || (t === 'P2' && (a.indicators || []).indexOf('exfil') > -1), notice: notice(a, t) }; }
function run(inputs) {
  var a; try { a = JSON.parse(inputs[0]); } catch (e) { return { error: 'The alert must be valid JSON: ' + e.message }; }
  var r = assess(a);
  return { stats: [['tier', r.tier], ['score', r.score], ['bring in the practice lead', r.escalate ? 'yes' : 'no']], items: [{ sev: r.tier === 'P1' ? 'high' : r.tier === 'P2' ? 'medium' : 'low', title: 'Why ' + r.tier, text: r.why.join(', ') }], pre: r.notice };
}
var SAMPLE_INPUTS = [JSON.stringify({ id: 'INC-2041', summary: 'a service account signing in from two countries and copying files to an external host', asset: 'FIN-FILESRV-02', assetCriticality: 'high', indicators: ['brute_force', 'priv_esc', 'exfil'], accountPrivileged: true, confirmed: true, dataTypes: ['pii', 'credentials'], containment: 'partial' }, null, 1)];
