/**
 * Vigilancia extendida para los informes: reúne análisis + evidencia de las 8 áreas
 * (credenciales expuestas, Office 365, mapa de ataques, XDR, superficie externa/ASM,
 * riesgo digital/DRP, postura de correo y cumplimiento normativo).
 * Cada área está aislada en try/catch: si una falla, el resto del informe sale igual.
 */
import { query } from '../../config/db';
import { env } from '../../config/env';
import { getIndexerClient } from '../wazuh/wazuh.client';
import { geolocate, isPublicIP } from '../geo/geoip.service';
import { getCompliance } from '../compliance/compliance.service';
import { getPosture } from '../email-posture/email-posture.service';
import { getGroups } from '../xdr/xdr.service';
import { getAttackGeo } from '../attacks/attacks.service';
import { getOverview } from '../aisec/aisec.service';

export interface CredItem { cuenta: string; brechas: number; nombres: string }
export interface AsmItem { sev: string; objetivo: string; detalle: string }
export interface DrpItem { sev: string; dominio: string; mx: boolean; detalle: string }
export interface PosturaDom { domain: string; score: number; grade: string; spf: string; dkim: string; dmarc: string; mx: string }
export interface FwItem { marco: string; total: number; controles: number }
export interface AtaqueItem { pais: string; count: number; ip: string; clasif: string }
export interface XdrItem { alertas: number; reglas: number; maxLevel: number; entidades: number; tipos: string; topRegla: string }
export interface O365Stats { logins: number; fallidos: number; mfaFail: number; usuarios: number; ipsPublicas: number; sharingAnon: number }

export interface Vigilancia {
  cred: { total: number; items: CredItem[] };
  asm: { total: number; criticos: number; dominios: number; activos: number; items: AsmItem[] };
  drp: { total: number; conMx: number; items: DrpItem[] };
  postura: PosturaDom[];
  cumplimiento: FwItem[];
  ataques: AtaqueItem[];
  xdr: { total: number; items: XdrItem[] };
  o365: O365Stats;
  aisec?: AiSecVig;
}
export interface AiSecVig { aiServices: number; shadowServices: number; sentMB: number; exfilFlagged: number; copInteractions: number; copUsers: number; jailbreak: number; xpia: number; agents: number; postureScore: number; topFindings: { category: string; status: string; finding: string }[]; topExfil: { host: string; service: string; mb: number }[]; agentList: { label: string; interactions: number }[] }

const FW_LABEL: Record<string, string> = {
  ley1581: 'Ley 1581 (Habeas Data)', iso27001: 'ISO/IEC 27001:2022', gdpr: 'GDPR',
  nist_800_53: 'NIST 800-53', nist: 'NIST 800-53', tsc: 'SOC 2 (TSC)',
};
// Marcos que aplican al cliente, en orden (PCI/HIPAA se omiten: no aplican).
const FW_ORDEN = ['ley1581', 'iso27001', 'gdpr', 'nist', 'tsc'];
const MFA_ERRORS = ['500121', '500071', '500571', '50076', '50074'];

// Marcas/dominios a EXCLUIR del informe (p. ej. marca legada que no corresponde
// al cliente actual). Coincide por subcadena sobre el dominio normalizado.
const REDACT_BRANDS = (process.env.REPORT_REDACT_DOMAINS || 'col-law.com,col-law.co,collaw')
  .split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
function esRedactado(valor: string | undefined | null): boolean {
  if (!REDACT_BRANDS.length) return false;
  const d = String(valor ?? '').toLowerCase();
  return REDACT_BRANDS.some((b) => d.includes(b));
}

async function esCount(body: unknown): Promise<number> {
  try {
    const { data } = await getIndexerClient().post<{ count: number }>(`/${env.WAZUH_ALERTS_INDEX}/_count`, body);
    return data.count ?? 0;
  } catch { return 0; }
}
async function esAgg(body: unknown): Promise<any> {
  try {
    const { data } = await getIndexerClient().post<any>(`/${env.WAZUH_ALERTS_INDEX}/_search`, body);
    return data;
  } catch { return { aggregations: {} }; }
}

export async function collectVigilancia(hours = 720): Promise<Vigilancia> {
  const gte = `now-${hours}h`;

  // ── 1. Credenciales expuestas ──
  let cred = { total: 0, items: [] as CredItem[] };
  try {
    const rows = await query<{ cuenta: string; num_brechas: number; nombres: string[] }>(
      `SELECT alias || '@' || domain AS cuenta, num_brechas,
              (SELECT array_agg(x) FROM (SELECT jsonb_array_elements_text(brechas) AS x LIMIT 6) s) AS nombres
         FROM credexp_accounts WHERE estado <> 'dismissed' ORDER BY num_brechas DESC NULLS LAST LIMIT 12`);
    const totalRow = await query<{ n: number }>(`SELECT count(*)::int AS n FROM credexp_accounts WHERE estado <> 'dismissed'`);
    cred = {
      total: totalRow[0]?.n ?? rows.length,
      items: rows.map((r) => ({ cuenta: r.cuenta, brechas: r.num_brechas ?? 0, nombres: (r.nombres || []).join(', ') })),
    };
  } catch { /* credexp opcional */ }

  // ── 2. Office 365 ──
  let o365: O365Stats = { logins: 0, fallidos: 0, mfaFail: 0, usuarios: 0, ipsPublicas: 0, sharingAnon: 0 };
  try {
    const f = (op: string, extra: unknown[] = []) => ({ query: { bool: { filter: [{ term: { 'data.office365.Operation': op } }, { range: { '@timestamp': { gte } } }, ...extra] } } });
    o365.logins = await esCount(f('UserLoggedIn'));
    o365.fallidos = await esCount(f('UserLoginFailed'));
    o365.mfaFail = await esCount(f('UserLoginFailed', [{ terms: { 'data.office365.ErrorNumber': MFA_ERRORS } }]));
    o365.sharingAnon = await esCount({ query: { bool: { filter: [{ terms: { 'data.office365.Operation': ['AnonymousLinkCreated', 'AnonymousLinkUsed'] } }, { range: { '@timestamp': { gte } } }] } } });
    const agg = await esAgg({ size: 0, query: { bool: { filter: [{ term: { 'data.office365.Operation': 'UserLoggedIn' } }, { range: { '@timestamp': { gte } } }] } }, aggs: { u: { cardinality: { field: 'data.office365.UserId' } }, ip: { cardinality: { field: 'data.office365.ClientIP' } } } });
    o365.usuarios = agg.aggregations?.u?.value ?? 0;
    o365.ipsPublicas = agg.aggregations?.ip?.value ?? 0;
  } catch { /* o365 opcional */ }

  // ── 3. Mapa de ataques ── (ventana = todo el periodo del informe, no solo 60 h)
  let ataques: AtaqueItem[] = [];
  try {
    const origenes = await getAttackGeo(hours).catch(() => [] as any[]);
    ataques = (origenes as any[]).filter((o) => o && o.threat)
      .sort((a, b) => (b.count || 0) - (a.count || 0)).slice(0, 8)
      .map((o) => ({ pais: o.country || '—', count: o.count || 0, ip: (o.ips && o.ips[0]) || '—', clasif: o.clasificacion || 'desconocido' }));
  } catch { /* attacks opcional */ }
  // Respaldo: si el servicio de ataques no devuelve orígenes, se derivan directamente
  // del indexer (IPs públicas de origen geolocalizadas), igual que en "Resultados".
  if (ataques.length === 0) {
    try {
      const agg = await esAgg({
        size: 0,
        query: { bool: { filter: [{ range: { timestamp: { gte, lte: 'now' } } }, { range: { 'rule.level': { gte: 7 } } }] } },
        aggs: {
          srcip: { terms: { field: 'data.srcip', size: 300 } },
          remip: { terms: { field: 'data.remip', size: 300 } },
        },
      });
      const buckets = [
        ...(agg.aggregations?.srcip?.buckets ?? []),
        ...(agg.aggregations?.remip?.buckets ?? []),
      ] as { key: string; doc_count: number }[];
      const porPais = new Map<string, { count: number; ip: string }>();
      for (const b of buckets) {
        if (!isPublicIP(b.key)) continue;
        const g = geolocate(b.key);
        if (!g) continue;
        const cur = porPais.get(g.country) ?? { count: 0, ip: b.key };
        cur.count += b.doc_count;
        porPais.set(g.country, cur);
      }
      ataques = [...porPais.entries()]
        .map(([pais, v]) => ({ pais, count: v.count, ip: v.ip, clasif: 'origen externo' }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 8);
    } catch { /* respaldo opcional */ }
  }

  // ── 4. XDR (correlación cross-dominio) ──
  let xdr = { total: 0, items: [] as XdrItem[] };
  try {
    const grupos = await getGroups('7d', 10).catch(() => [] as any[]);
    const g = grupos as any[];
    xdr = {
      total: g.length,
      items: g.sort((a, b) => (b.maxLevel || 0) - (a.maxLevel || 0) || (b.alertas || 0) - (a.alertas || 0)).slice(0, 6)
        .map((x) => ({ alertas: x.alertas || 0, reglas: x.reglas || 0, maxLevel: x.maxLevel || 0, entidades: (x.entidades || []).length, tipos: (x.tipos || []).join(', '), topRegla: (x.topReglas && x.topReglas[0]?.desc) || '' })),
    };
  } catch { /* xdr opcional */ }

  // ── 5. Superficie externa (ASM) ──
  let asm = { total: 0, criticos: 0, dominios: 0, activos: 0, items: [] as AsmItem[] };
  try {
    const rows = await query<{ severidad: string; tipo: string; host: string; ip: string; puerto: number; domain: string; detalle: string }>(
      `SELECT severidad, tipo, coalesce(host,'') AS host, coalesce(ip,'') AS ip, coalesce(puerto,0) AS puerto, coalesce(domain,'') AS domain, coalesce(detalle,'') AS detalle
         FROM asm_findings WHERE estado='open' ORDER BY CASE severidad WHEN 'critica' THEN 1 WHEN 'alta' THEN 2 WHEN 'media' THEN 3 ELSE 4 END LIMIT 10`);
    const c = await query<{ n: number; crit: number }>(`SELECT count(*)::int AS n, count(*) FILTER (WHERE severidad IN ('critica','alta'))::int AS crit FROM asm_findings WHERE estado='open'`);
    const dom = await query<{ n: number }>(`SELECT count(*)::int AS n FROM asm_domains WHERE habilitado IS NOT false`).catch(() => [{ n: 0 }]);
    const act = await query<{ n: number }>(`SELECT count(DISTINCT coalesce(host,ip))::int AS n FROM asm_assets`).catch(() => [{ n: 0 }]);
    asm = {
      total: c[0]?.n ?? rows.length, criticos: c[0]?.crit ?? 0,
      dominios: dom[0]?.n ?? 0, activos: act[0]?.n ?? 0,
      items: rows.map((r) => ({ sev: r.severidad, objetivo: `${r.host || r.domain || r.ip}${r.puerto ? ':' + r.puerto : ''}`, detalle: r.detalle || r.tipo })),
    };
  } catch { /* asm opcional */ }

  // ── 6. Riesgo digital (DRP) ──
  let drp = { total: 0, conMx: 0, items: [] as DrpItem[] };
  try {
    const rows = await query<{ severidad: string; dominio: string; mx: boolean; detalle: string }>(
      `SELECT severidad, coalesce(dominio,'') AS dominio, (meta->>'mx')='true' AS mx, coalesce(detalle,'') AS detalle
         FROM drp_findings WHERE estado='open' ORDER BY (meta->>'mx')='true' DESC, CASE severidad WHEN 'critica' THEN 1 WHEN 'alta' THEN 2 WHEN 'media' THEN 3 ELSE 4 END LIMIT 12`);
    const c = await query<{ n: number; mx: number }>(`SELECT count(*)::int AS n, count(*) FILTER (WHERE (meta->>'mx')='true')::int AS mx FROM drp_findings WHERE estado='open'`);
    drp = {
      total: c[0]?.n ?? rows.length, conMx: c[0]?.mx ?? 0,
      items: rows.map((r) => ({ sev: r.severidad, dominio: r.dominio, mx: r.mx, detalle: r.detalle })),
    };
  } catch { /* drp opcional */ }

  // ── 7. Postura de correo ──
  let postura: PosturaDom[] = [];
  try {
    const doms = await getPosture().catch(() => [] as any[]);
    postura = (doms as any[]).map((d) => {
      const get = (k: string) => (d.checks || []).find((c: any) => c.key === k)?.grade || '—';
      return { domain: d.domain, score: d.score ?? 0, grade: d.grade || '—', spf: get('spf'), dkim: get('dkim'), dmarc: get('dmarc'), mx: get('mx') };
    });
  } catch { /* postura opcional */ }

  // ── 8. Cumplimiento normativo ──
  let cumplimiento: FwItem[] = [];
  try {
    const comp = await getCompliance(hours).catch(() => ({ frameworks: {} as Record<string, any> }));
    const fw = (comp.frameworks || {}) as Record<string, any>;
    cumplimiento = FW_ORDEN.filter((k) => fw[k]).map((k) => ({
      marco: FW_LABEL[k] || k.toUpperCase(), total: fw[k].total ?? 0, controles: fw[k].controlesCubiertos ?? 0,
    }));
  } catch { /* compliance opcional */ }

  // ── 9. Seguridad de IA ──
  let aisec: Vigilancia['aisec'];
  try {
    const ov = await getOverview('30d');
    aisec = {
      aiServices: ov.inventory.kpis.aiServices, shadowServices: ov.inventory.kpis.shadowServices,
      sentMB: ov.exfil.totalSentMB, exfilFlagged: ov.exfil.flagged,
      copInteractions: ov.copilot.interactions, copUsers: ov.copilot.users,
      jailbreak: ov.copilot.jailbreakAttempts, xpia: ov.copilot.xpiaAttempts, agents: ov.copilot.agents.length,
      postureScore: ov.posture.score,
      topFindings: ov.posture.items.filter((i) => i.status !== 'ok').slice(0, 4).map((i) => ({ category: i.category, status: i.status, finding: i.finding })),
      topExfil: ov.exfil.rows.slice(0, 4).map((r) => ({ host: r.host || r.srcip, service: r.name, mb: r.sentMB })),
      agentList: ov.copilot.agents.slice(0, 6).map((a) => ({ label: a.label, interactions: a.interactions })),
    };
  } catch { /* aisec opcional */ }

  // ── Redacción: excluir del informe la marca/dominio legado (no corresponde al cliente) ──
  if (REDACT_BRANDS.length) {
    const credItems = cred.items.filter((c) => !esRedactado(c.cuenta.split('@')[1]));
    cred = { total: credItems.length, items: credItems };

    const drpItems = drp.items.filter((d) => !esRedactado(d.dominio) && !esRedactado(d.detalle));
    drp = { total: drpItems.length, conMx: drpItems.filter((d) => d.mx).length, items: drpItems };

    postura = postura.filter((d) => !esRedactado(d.domain));

    const asmItems = asm.items.filter((a) => !esRedactado(a.objetivo) && !esRedactado(a.detalle));
    asm = { total: asmItems.length, criticos: asmItems.filter((a) => a.sev === 'critica' || a.sev === 'alta').length, dominios: asm.dominios, activos: asm.activos, items: asmItems };
  }

  return { cred, asm, drp, postura, cumplimiento, ataques, xdr, o365, aisec };
}
