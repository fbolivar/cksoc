/**
 * Sección "Alcance del servicio — qué hace su SOC por usted".
 * Traduce los módulos de la plataforma a los 6 resultados que entrega el servicio
 * (visibilidad, detección, respuesta, postura, investigación y evidencia), con las
 * cifras reales del periodo tomadas del mismo objeto Vigilancia que ya se recolecta.
 * Se renderiza tanto en el informe ejecutivo (modo 'exec') como en el técnico ('tech').
 */
import type { Vigilancia } from './vigilancia.data';

const C = { tinta: '#16323A', marca: '#0B7285', texto: '#33474e', soft: '#5b6b72', linea: '#e2e8ea', zebra: '#f5f9fa', head: '#0A2E36' };

function esc(s: unknown): string {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}
const num = (n: number | undefined): string => (n ?? 0).toLocaleString('es-CO');

interface Pilar {
  n: number;
  titulo: string;
  desc: string;
  metrica: string;   // cifra/headline del periodo (ya en HTML permitido: <b>)
  modulos: string;   // módulos que lo entregan
  activo: boolean;   // true = detectores que avisan solos; false = panel/consulta
}

export function seccionAlcanceServicio(v: Vigilancia | undefined, modo: 'exec' | 'tech' = 'exec'): string {
  const o = v?.o365;

  const pilares: Pilar[] = [
    {
      n: 1, activo: true,
      titulo: 'Visibilidad',
      desc: 'Centraliza y vigila 24/7 lo que antes nadie leía: firewall, red, identidad y nube.',
      metrica: o ? `<b>${num(o.logins)}</b> inicios de sesión y <b>${num(o.fallidos)}</b> intentos fallidos vigilados en M365` : 'Monitoreo continuo de perímetro, red y nube',
      modulos: 'Centro de Comando · Alertas · Mapa de ataques · NDR · Flujos · Activos · Salud del SIEM · NOC',
    },
    {
      n: 2, activo: true,
      titulo: 'Detección',
      desc: 'Detectores automáticos que disparan una alerta en cuanto aparece una amenaza, aunque nadie esté mirando.',
      metrica: `<b>${num(o?.mfaFail)}</b> ataques de identidad frenados por MFA${(v?.cred.total ?? 0) > 0 ? ` y <b>${num(v?.cred.total)}</b> credenciales filtradas detectadas` : ''}${v?.aisec ? ` · IA monitoreada (${num(v.aisec.jailbreak + v.aisec.xpia)} intentos de abuso)` : ''}`,
      modulos: 'ITDR · Persistencia de identidad · Anti-BEC · Riesgo de datos en nube · OAuth · Ransomware Intel · Seguridad de IA · ASM · DRP · Exposición de credenciales · UEBA',
    },
    {
      n: 3, activo: true,
      titulo: 'Respuesta',
      desc: 'No solo avisa: contiene. Bloqueo de IPs atacantes y aislamiento, automático con aprobación humana.',
      metrica: 'Contención activa: bloqueo en firewall (SOAR) + consultor autónomo cada 30 min (ver Resultados del periodo)',
      modulos: 'Respuesta · SonicWall · SOAR · EDR · Analista autónomo',
    },
    {
      n: 4, activo: false,
      titulo: 'Postura',
      desc: 'Mide qué tan expuesto está el cliente y da el camino para bajar el riesgo.',
      metrica: `<b>${num(v?.asm.total)}</b> hallazgos de superficie externa (${num(v?.asm.criticos)} críticos)${(v?.drp.total ?? 0) > 0 ? ` · <b>${num(v?.drp.total)}</b> dominios de suplantación` : ''}${(v?.cumplimiento||[]).length ? ` · ${(v?.cumplimiento||[]).length} marcos de cumplimiento monitoreados (Ley 1581, ISO 27001…)` : ''}`,
      modulos: 'Scorecard A-F · Vulnerabilidades · Hardening CIS · Posturas de correo y permisos · Cumplimiento',
    },
    {
      n: 5, activo: false,
      titulo: 'Investigación',
      desc: 'Convierte alertas sueltas en un caso con causa raíz, alcance y acciones.',
      metrica: `<b>${num(v?.xdr.total)}</b> investigaciones correlacionadas cross-dominio (XDR) en la ventana`,
      modulos: 'XDR · Grafo · Dossier con IA · Threat Hunting · Velociraptor · Threat Intelligence',
    },
    {
      n: 6, activo: false,
      titulo: 'Evidencia y cumplimiento',
      desc: 'Demuestra el valor del servicio y respalda auditorías con informes y métricas.',
      metrica: 'Informes ejecutivo y técnico con marca · métricas de servicio · soporte Ley 1581 / ISO 27001',
      modulos: 'Reportes · Resumen Ejecutivo · Cumplimiento (PDF) · Métricas',
    },
  ];

  const card = (pl: Pilar): string => {
    const badge = pl.activo
      ? `<span style="display:inline-block;padding:0 6px;border-radius:9px;font-size:7.5pt;font-weight:700;color:#fff;background:#b91c1c">DETECTA Y AVISA</span>`
      : `<span style="display:inline-block;padding:0 6px;border-radius:9px;font-size:7.5pt;font-weight:700;color:#fff;background:${C.marca}">CONSULTA Y EVIDENCIA</span>`;
    return `<td style="width:50%;vertical-align:top;padding:5px">
      <div style="border:1px solid ${C.linea};border-radius:8px;padding:9px 11px;background:${C.zebra};page-break-inside:avoid">
        <div style="font-family:'Space Grotesk',sans-serif;font-weight:700;font-size:11pt;color:${C.tinta};margin-bottom:2px">${pl.n}. ${esc(pl.titulo)} &nbsp;${badge}</div>
        <div style="font-size:9pt;color:${C.texto};line-height:1.45;margin-bottom:5px">${esc(pl.desc)}</div>
        <div style="font-size:9pt;color:${C.tinta};line-height:1.45;margin-bottom:5px">${pl.metrica}</div>
        <div style="font-size:7.8pt;color:${C.soft};line-height:1.35">${esc(pl.modulos)}</div>
      </div>
    </td>`;
  };

  const rows: string[] = [];
  for (let i = 0; i < pilares.length; i += 2) {
    rows.push(`<tr>${card(pilares[i])}${pilares[i + 1] ? card(pilares[i + 1]) : '<td style="width:50%"></td>'}</tr>`);
  }

  const intro = modo === 'exec'
    ? 'Su servicio de SOC gestionado entrega seis resultados concretos. Las cifras siguientes son del periodo de este informe; los recuadros rojos trabajan de forma automática y continua, los azules sustentan la postura y la evidencia.'
    : 'Mapa del servicio: cada pilar agrupa los módulos de la plataforma que lo entregan, con las cifras reales del periodo. Los recuadros rojos son detectores activos (alertan por Telegram); los azules son paneles de postura, investigación y evidencia.';

  return `
    <h2 style="font-size:15pt;color:${C.tinta};margin:26px 0 6px;padding:0 0 6px;border-bottom:2px solid ${C.marca};page-break-after:avoid;font-family:'Space Grotesk',sans-serif;font-weight:700">Alcance del servicio — qué hace su SOC por usted</h2>
    <p style="font-size:10pt;line-height:1.55;color:${C.texto};margin:0 0 8px;text-align:justify">${intro}</p>
    <table style="width:100%;border-collapse:collapse;margin:2px 0 10px">${rows.join('')}</table>`;
}
