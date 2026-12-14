import { PDFDocument, StandardFonts, rgb } from 'pdf-lib';
import type { SecurityScore } from './securityScore';

type ReportContext = {
  tenantName?: string;
  totalRequests?: number;
  blockedRequests?: number;
  discoveredEndpoints?: number;
  shadowApis?: number;
  correlations?: number;
};

export async function buildExecutiveReport(score: SecurityScore, ctx: ReportContext = {}, generatedAt = new Date().toISOString()) {
  const document = await PDFDocument.create();

  // ─── Página 1: Resumo Executivo ────────────────────────────────────────
  const page = document.addPage([595, 842]);
  const regular = await document.embedFont(StandardFonts.Helvetica);
  const bold = await document.embedFont(StandardFonts.HelveticaBold);

  // Header
  page.drawText('DurtOne', { x: 48, y: 790, size: 12, font: bold, color: rgb(0.06, 0.18, 0.2) });
  page.drawText('Relatório Executivo de Segurança', { x: 48, y: 768, size: 22, font: bold, color: rgb(0.06, 0.18, 0.2) });

  const tenantLine = ctx.tenantName ? `Tenant: ${ctx.tenantName}` : '';
  page.drawText(`${tenantLine}  ·  Gerado em ${new Date(generatedAt).toLocaleDateString('pt-BR')} às ${new Date(generatedAt).toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' })}`, { x: 48, y: 746, size: 10, font: regular, color: rgb(0.35, 0.4, 0.4) });

  // Score principal
  page.drawText('Pontuação de Segurança', { x: 48, y: 700, size: 14, font: bold, color: rgb(0.06, 0.18, 0.2) });
  const scoreColor = score.score >= 70 ? rgb(0.05, 0.45, 0.42) : score.score >= 40 ? rgb(0.8, 0.6, 0.1) : rgb(0.7, 0.2, 0.15);
  page.drawText(`${score.score}/100`, { x: 48, y: 665, size: 36, font: bold, color: scoreColor });

  // Status label
  const statusLabel = score.score >= 80 ? 'EXCELENTE' : score.score >= 60 ? 'BOM' : score.score >= 40 ? 'MODERADO' : 'CRÍTICO';
  page.drawText(statusLabel, { x: 200, y: 675, size: 14, font: bold, color: scoreColor });

  // Componentes
  page.drawText('Componentes', { x: 48, y: 620, size: 14, font: bold, color: rgb(0.06, 0.18, 0.2) });
  const components: Array<[string, string, string, string]> = [
    ['DurtWall (WAF)', `${score.components.waf}/100`, '40%', score.components.waf >= 60 ? '●' : '●'],
    ['DurtGuardian (CSPM)', `${score.components.cspm}/100`, '30%', score.components.cspm >= 60 ? '●' : '●'],
    ['DurtScope (ITDR)', `${score.components.itdr}/100`, '30%', score.components.itdr >= 60 ? '●' : '●'],
  ];
  let y = 588;
  for (const [label, value, weight] of components) {
    page.drawText(label, { x: 60, y, size: 12, font: regular });
    page.drawText(value, { x: 320, y, size: 12, font: bold });
    page.drawText(`Peso: ${weight}`, { x: 400, y, size: 10, font: regular, color: rgb(0.35, 0.4, 0.4) });
    y -= 26;
  }

  // Métricas de tráfego (se disponíveis)
  if (ctx.totalRequests !== undefined) {
    page.drawText('Tráfego', { x: 48, y: y - 20, size: 14, font: bold, color: rgb(0.06, 0.18, 0.2) });
    y -= 48;
    const trafficRows: Array<[string, string]> = [
      ['Requisições totais', String(ctx.totalRequests)],
      ['Bloqueadas', String(ctx.blockedRequests ?? 0)],
      ['Endpoints descobertos', String(ctx.discoveredEndpoints ?? 0)],
      ['Shadow APIs', String(ctx.shadowApis ?? 0)],
      ['Correlações', String(ctx.correlations ?? 0)],
    ];
    for (const [label, value] of trafficRows) {
      page.drawText(label, { x: 60, y, size: 11, font: regular });
      page.drawText(value, { x: 320, y, size: 11, font: bold });
      y -= 22;
    }
  }

  // Recomendações
  page.drawText('Recomendações', { x: 48, y: 180, size: 14, font: bold, color: rgb(0.06, 0.18, 0.2) });
  const recommendations: string[] = [];
  if (score.components.waf < 50) recommendations.push('Ative o modo "block" no DurtWall para bloquear ataques automaticamente.');
  if (score.components.cspm < 50) recommendations.push('Configure contas cloud no DurtGuardian para monitorar postura de segurança.');
  if (score.components.itdr < 50) recommendations.push('Adicione provedores de identidade no DurtScope para monitorar riscos.');
  if ((ctx.shadowApis ?? 0) > 0) recommendations.push('Revise as Shadow APIs detectadas e documente ou remova endpoints não autorizados.');
  if ((ctx.blockedRequests ?? 0) > 100) recommendations.push('Alto volume de bloqueios — revise as regras WAF para evitar falsos positivos.');
  if (recommendations.length === 0) recommendations.push('Nenhuma ação urgente. Mantenha o monitoramento ativo.');

  y = 155;
  for (const rec of recommendations.slice(0, 5)) {
    const words = rec.split(' ');
    let line = '';
    for (const word of words) {
      const test = line ? `${line} ${word}` : word;
      if (test.length > 75) {
        page.drawText(`• ${line}`, { x: 60, y, size: 10, font: regular });
        y -= 16;
        line = word;
      } else {
        line = test;
      }
    }
    if (line) {
      page.drawText(`• ${line}`, { x: 60, y, size: 10, font: regular });
      y -= 16;
    }
  }

  // Footer
  page.drawText('Relatório gerado automaticamente pelo DurtOne Control Plane.', { x: 48, y: 60, size: 8, font: regular, color: rgb(0.5, 0.5, 0.5) });
  page.drawText('DurtOne · Segurança Corporativa · https://durtone.com', { x: 48, y: 45, size: 8, font: regular, color: rgb(0.5, 0.5, 0.5) });

  return document.save();
}
