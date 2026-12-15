// Vista compartida de la laptop y el teléfono. Los valores llegan del lector de R4.
function renderR4Telemetry(box, sample, transfer, frozen=false){
 box.hidden=!sample
 if(!sample)return
 const value=JSON.stringify([sample,transfer,frozen])
 if(box.dataset.value===value)return
 box.dataset.value=value;box.replaceChildren()
 const row=(name,value)=>{
  const cell=document.createElement('div'),label=document.createElement('strong'),text=document.createElement('span')
  label.textContent=name;text.textContent=value;cell.append(label,text);box.append(cell)
 }
 const number=n=>Number.isFinite(n)?n.toLocaleString('es-PE',{maximumFractionDigits:4}):'—'
 const stamp=n=>Number.isFinite(n)?new Date(n*1000).toLocaleTimeString('es-PE',{timeZone:'America/Lima',hour12:false}):'—'
 row(frozen?'Al comprobar':'Lecturas del VNRT',stamp(sample.checked_at)+' · Lima')
 row('Recorrido',(sample.origin||'Reservando equipo')+' → SW2 → '+sample.dest.toUpperCase())
 row('Puerto del cliente',sample.port?'RX '+number(sample.port.rx_mbps)+' · TX '+number(sample.port.tx_mbps)+' Mb/s':'Sin lectura reciente')
 row('Servidor',sample.service?number(sample.service.mbps)+' Mb/s · '+number(sample.service.pps)+' paquetes/s':'Sin lectura reciente')
 row('Riesgo R4',sample.service?number(sample.service.risk)+'/100':'Sin lectura reciente')
 row('Recomendación',({NONE:'Sin acción sugerida',METER:'Limitar',DROP:'Bloquear'})[sample.recommendation]||'Sin lectura reciente')
 const rule=sample.rule||{}
 row('Medida R4',rule.state==='none'?'Sin medida activa reportada':rule.action||'Sin lectura reciente')
 row('Comprobación SW2',rule.state==='verified'?rule.action+' observado · '+number(rule.packets)+' paquetes acumulados':rule.state==='unconfirmed'?'La medida aún no está confirmada en el switch':'Sin regla confirmada para este par')
 if(rule.state==='verified')row('Muestra de regla',stamp(rule.at)+' · '+Math.ceil(rule.left)+' s restantes en esa lectura')
 if(transfer){
  row('Consulta HTTPS',transfer.requests.map(r=>r.http_code?'HTTP '+r.http_code:'Sin respuesta HTTP').join(' / '))
  row('Transferencia recibida',number(transfer.bytes)+' bytes · '+number(transfer.elapsed_ms)+' ms')
 }
 row('Suricata · ventana de consulta',sample.ids==null?'Sin lectura reciente':sample.ids+' alertas')
 const names={detect:'Detección',meter:'METER',mitigate:'DROP',mitigate_l7:'Mitigación L7',expire:'Expiración',manual_unblock:'Retiro manual',escalate:'Escalamiento'}
 row('Eventos del par',sample.events.length?sample.events.map(e=>stamp(e.at)+' · '+names[e.kind]+(e.verified?' registrado como verificado':'')+(e.same_second?' · mismo segundo de inicio':'')).join(' / '):sample.events_at?'Sin eventos nuevos en la ventana':'Sin historial reciente')
 const note=document.createElement('p')
 note.textContent='Los caudales son totales del puerto y del servidor. Los eventos pueden incluir otra actividad del mismo par. Una consulta sin respuesta no demuestra un bloqueo.'
 box.append(note)
}
