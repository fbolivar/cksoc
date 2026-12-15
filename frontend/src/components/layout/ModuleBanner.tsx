/**
 * Banner auto-explicativo por módulo: dice en 1 frase QUÉ hace cada panel y si
 * GENERA ALERTAS por sí solo (detector activo) o es un PANEL DE CONSULTA
 * (posture/investigación/entregable, no alerta solo). Se muestra arriba del
 * contenido según la ruta. Se puede ocultar por módulo (localStorage).
 */
import { useState } from 'react';
import { useLocation } from 'react-router-dom';
import { Info, BellRing, Search, X } from 'lucide-react';

type Kind = 'alert' | 'tool';
interface ModInfo { kind: Kind; text: string }

// Mapa ruta -> descripción. 'alert' = detector activo (avisa por Telegram).
// 'tool' = panel de consulta (no alerta por sí solo).
const INFO: Record<string, ModInfo> = {
  '/exposicion': { kind: 'tool', text: 'Nota A–F de exposición externa; agrega ASM, correo, credenciales, DRP y ransomware en una sola calificación ejecutiva.' },
  '/mitre': { kind: 'tool', text: 'Mapea tus detecciones al marco MITRE ATT&CK para ver qué técnicas de ataque tienes cubiertas.' },
  '/ransomware': { kind: 'alert', text: 'Vigila sitios de extorsión (ransomware.live) y avisa si aparece tu marca, país o sector.' },
  '/darkweb': { kind: 'tool', text: 'Centro de fugas: unifica extorsión y credenciales filtradas. La fuente GitHub requiere token.' },
  '/seguridad-ia': { kind: 'alert', text: 'Inventario de IA usada en la red (por SNI) + monitoreo de M365 Copilot (jailbreak / inyección de prompts).' },
  '/llm-guard': { kind: 'tool', text: 'Firewall de prompts del propio pipeline de IA del SOC: redacta secretos y frena inyección de prompts.' },
  '/ddos': { kind: 'tool', text: 'Detecta DDoS, amplificación y bots/scraping sobre los flujos del SonicWall; permite bloquear en 1 clic.' },
  '/amenazas-api': { kind: 'tool', text: 'Scorecard OWASP API Top 10 por correlación de DDoS/Bots + APIs expuestas.' },
  '/analitica-api': { kind: 'tool', text: 'Detecta abuso de APIs (BOLA / broken-auth) desde el access log; requiere onboardear el log del cliente.' },
  '/itdr': { kind: 'alert', text: 'Amenazas de identidad: viaje imposible y fatiga de MFA sobre los inicios de sesión de M365.' },
  '/persistencia-identidad': { kind: 'alert', text: 'Avisa cambios sospechosos de MFA, delegación de buzón, Acceso Condicional y reset de tokens.' },
  '/oauth-apps': { kind: 'alert', text: 'Inventario de apps de terceros consentidas en el tenant y su riesgo (consent phishing).' },
  '/riesgo-datos-nube': { kind: 'alert', text: 'Detecta ráfagas de borrado/descarga/compartición en OneDrive/SharePoint (ransomware-nube o exfiltración).' },
  '/bec': { kind: 'alert', text: 'Anti-BEC: reglas de reenvío maliciosas y URLs/adjuntos peligrosos en el correo.' },
  '/clawback': { kind: 'tool', text: 'Herramienta para retirar (claw-back) un correo ya entregado de los buzones. Acción manual del analista.' },
  '/postura-correo': { kind: 'tool', text: 'Estado de SPF / DKIM / DMARC / MX del dominio del cliente.' },
  '/postura-permisos': { kind: 'tool', text: 'Invitados externos, dominios con acceso y compartición externa/anónima en M365.' },
  '/xdr': { kind: 'tool', text: 'Grafo de actividad cross-dominio para investigar un incidente conectando entidades relacionadas.' },
  '/dossier': { kind: 'tool', text: 'Genera con IA un expediente forense del incidente (narrativa + causa raíz + MITRE + acciones).' },
  '/exposicion-credenciales': { kind: 'alert', text: 'Credenciales del cliente filtradas en brechas (Have I Been Pwned); escaneo diario.' },
  '/asm': { kind: 'alert', text: 'Descubre y escanea tu superficie expuesta a Internet (subdominios, puertos, TLS, IOC).' },
  '/exposicion-apis': { kind: 'tool', text: 'Descubre APIs, Swagger, GraphQL y Actuator expuestos sobre la superficie ASM.' },
  '/drp': { kind: 'alert', text: 'Riesgo digital: dominios de suplantación (typosquatting) registrados y menciones.' },
  '/takedown': { kind: 'tool', text: 'Arma la solicitud de retiro de un dominio de suplantación con la evidencia (no la envía).' },
  '/factor-humano': { kind: 'tool', text: 'Riesgo por usuario: combina señales de comportamiento y exposición por persona.' },
  '/cumplimiento': { kind: 'tool', text: 'Cobertura de monitoreo frente a Ley 1581 / ISO 27001:2022 / GDPR, con informe PDF.' },
};

export function ModuleBanner() {
  const { pathname } = useLocation();
  const info = INFO[pathname];
  const [hidden, setHidden] = useState<boolean>(() => {
    try { return localStorage.getItem('hw_modinfo_hidden:' + pathname) === '1'; } catch { return false; }
  });
  if (!info || hidden) return null;

  const isAlert = info.kind === 'alert';
  const dismiss = () => {
    setHidden(true);
    try { localStorage.setItem('hw_modinfo_hidden:' + pathname, '1'); } catch { /* per-viewer */ }
  };

  return (
    <div className="mb-4 flex items-start gap-3 rounded-xl border border-border bg-secondary/40 px-4 py-2.5 text-xs">
      <Info className="mt-0.5 h-4 w-4 shrink-0 text-primary" />
      <div className="flex-1 leading-relaxed text-muted-foreground">
        <span
          className={
            'mr-2 inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-semibold ' +
            (isAlert
              ? 'bg-red-500/10 text-red-600 dark:text-red-400'
              : 'bg-sky-500/10 text-sky-600 dark:text-sky-400')
          }
        >
          {isAlert ? <BellRing className="h-3 w-3" /> : <Search className="h-3 w-3" />}
          {isAlert ? 'Detector activo · avisa por Telegram' : 'Panel de consulta · no alerta por sí solo'}
        </span>
        <span className="text-foreground/80">{info.text}</span>
      </div>
      <button onClick={dismiss} className="shrink-0 text-muted-foreground/60 hover:text-foreground" aria-label="Ocultar">
        <X className="h-3.5 w-3.5" />
      </button>
    </div>
  );
}
