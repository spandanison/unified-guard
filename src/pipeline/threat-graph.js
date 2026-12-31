/** Stage 5: Threat Graph Analysis — build a small graph of entities and relationships. */
export function buildThreatGraph(rawUrl, pageData = {}) {
  const nodes = [];
  const edges = [];
  try {
    const u = new URL(rawUrl);
    nodes.push({ id: `domain:${u.hostname}`, type: 'domain', label: u.hostname });
    for (const s of (pageData.externalScripts || []).slice(0, 20)) {
      try {
        const su = new URL(s);
        const id = `script:${su.hostname}`;
        if (!nodes.find(n => n.id === id)) nodes.push({ id, type: 'script-host', label: su.hostname });
        edges.push({ from: `domain:${u.hostname}`, to: id, relation: 'loads-script' });
      } catch { /* ignore */ }
    }
    for (const f of (pageData.iframes || []).slice(0, 20)) {
      if (f && f.src) {
        try {
          const iu = new URL(f.src, rawUrl);
          const id = `iframe:${iu.hostname}`;
          if (!nodes.find(n => n.id === id)) nodes.push({ id, type: 'iframe-host', label: iu.hostname });
          edges.push({ from: `domain:${u.hostname}`, to: id, relation: f.hidden ? 'hidden-iframe' : 'iframe' });
        } catch { /* ignore */ }
      }
    }
  } catch { /* ignore */ }
  return { nodes, edges };
}
