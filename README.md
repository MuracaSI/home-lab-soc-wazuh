# Home Lab – SOC con Wazuh sobre Proxmox

Laboratorio de detección y respuesta (Blue Team) montado sobre Proxmox VE.
Despliega un SIEM (Wazuh) monitorizando un endpoint Linux en una red aislada,
y documenta la detección de actividad sospechosa real generada dentro del lab.

> **Estado:** Fase 1 completada (SIEM + endpoint monitorizado).
> Fase 2 en curso (ataque de fuerza bruta y respuesta automática).

---

## Arquitectura

Red de laboratorio aislada (`vmbr1`, `10.10.10.0/24`) sobre un nodo Proxmox,
con salida a internet por NAT a través del Wi-Fi del host.

```
                    Internet
                       |
                   (NAT / Wi-Fi)
                       |
        +------------- Proxmox VE (MF-Lab) -------------+
        |              bridge vmbr1 10.10.10.1/24       |
        |                                               |
        |   +---------------------+   +---------------+ |
        |   | Wazuh Manager       |   | Víctima Ubuntu| |
        |   | 10.10.10.110        |<--| 10.10.10.120  | |
        |   | v4.14.8 all-in-one  |   | agente 4.14.8 | |
        |   | (manager+indexer+   |   | OpenSSH       | |
        |   |  dashboard)         |   |               | |
        |   +---------------------+   +---------------+ |
        |                                               |
        |   [Pendiente] Kali 10.10.10.50 (atacante)     |
        +-----------------------------------------------+
```

| Componente | IP | Rol | SO / Versión |
|---|---|---|---|
| Proxmox VE | 192.168.1.2 | Hipervisor | PVE 9.2 |
| Wazuh Manager | 10.10.10.110 | SIEM (all-in-one) | Ubuntu 24.04 / Wazuh 4.14.8 |
| Víctima | 10.10.10.120 | Endpoint monitorizado | Ubuntu 24.04.3 / agente 4.14.8 |
| Kali *(pendiente)* | 10.10.10.50 | Atacante | Kali Linux |

**Convención de direccionamiento:** el ID de la VM en Proxmox coincide con el
último octeto de su IP (VM 110 → .110, VM 120 → .120).

---

## Fase 1 – Despliegue del SIEM y el endpoint

### 1. Wazuh Manager
- Instalación all-in-one (manager + indexer + dashboard) con el script oficial.
- Acceso al panel por túnel SSH desde una máquina fuera de la red del lab:
  ```
  ssh -L 8443:10.10.10.110:443 root@192.168.1.2
  # navegador -> https://localhost:8443
  ```

### 2. Endpoint víctima
- VM Ubuntu Server 24.04.3 en `vmbr1`, IP estática `10.10.10.120`.
- OpenSSH habilitado (activación por socket deshabilitada a favor del servicio,
  para dejarlo escuchando de forma permanente).
- Agente Wazuh instalado y auto-registrado contra el manager por el puerto 1515:
  ```
  sudo WAZUH_MANAGER='10.10.10.110' WAZUH_AGENT_NAME='victima-ubuntu' \
       dpkg -i ./wazuh-agent_4.14.8-1_amd64.deb
  sudo systemctl enable --now wazuh-agent
  ```
- Conexión confirmada: `Connected to the server ([10.10.10.110]:1514/tcp)`.

![Agente victima-ubuntu en estado Active en el panel de Wazuh](images/01-agente-activo.png)

---

## Detecciones capturadas

Eventos generados durante el propio montaje y detectados por Wazuh.
Ilustran la idea central de un SIEM: registra la actividad sin saber si es
legítima; interpretarla es trabajo del analista.

| # | Evento | Regla | Nivel | MITRE ATT&CK |
|---|---|---|---|---|
| 1 | Fallo de autenticación en consola local | 2501 | 5 | – |
| 2 | Escalada de privilegios con `sudo` a root | 5402 | 3 | T1548.003 (Sudo and Sudo Caching) |
| 3 | Evaluación CIS Benchmark (SCA) del endpoint | SCA | – | – |

### 1. Fallo de autenticación (regla 2501)

Intentos de login fallidos en la consola. Un fallo aislado es nivel 5: Wazuh lo
registra, pero no lo trata todavía como ataque. La correlación de múltiples
fallos (fuerza bruta) es lo que elevará el nivel en la Fase 2.

![Alerta regla 2501 – FAILED LOGIN](images/02-login-fallido-2501.png)

### 2. Escalada de privilegios con sudo (regla 5402)

Uso de `sudo` para ejecutar comandos como root. Wazuh lo mapea a
**MITRE ATT&CK T1548.003** (Sudo and Sudo Caching), táctica de
*Privilege Escalation*. El SIEM no sabe si el uso es legítimo o de un atacante:
esa valoración es trabajo del analista.

![Alerta regla 5402 – sudo to ROOT, T1548.003](images/03-sudo-root-5402.png)

### 3. Evaluación de configuración CIS (SCA)

Escaneo *Security Configuration Assessment* del endpoint contra el
**CIS Benchmark de Ubuntu 24.04**: 279 controles, 119 superados y 118 fallidos
(**score ~50%**). Da una línea base de hardening y una lista priorizada de
mejoras (ej.: endurecer la configuración de SSH según las remediaciones).

> Nota: el propio manager obtuvo ~47% en su escaneo SCA, útil como comparación
> entre dos equipos del lab.

![Resultado del escaneo SCA / CIS Ubuntu 24.04 en la víctima](images/04-sca-cis-victima.png)

---

## Fase 2 – Ataque y respuesta _(en curso)_

Pendiente para la siguiente sesión:

1. **Conectar el atacante a la red del lab**
   - Dar IP de la red `10.10.10.0/24` al equipo que aloja Kali.
   - Configurar el adaptador de Kali en modo puente sobre esa interfaz
     (IP objetivo `10.10.10.50`).
2. **Ataque de fuerza bruta SSH** desde Kali contra la víctima:
   ```
   hydra -l victima -P <diccionario> ssh://10.10.10.120
   ```
3. **Detección:** identificar qué regla de brute-force salta en Wazuh
   (ej. "Multiple authentication failures") y medir en cuánto tiempo.
4. **Respuesta automática:** activar *Active Response* (`firewall-drop`) para
   que el manager bloquee automáticamente la IP atacante, y repetir el ataque
   para verificar el bloqueo.
5. **Hardening:** aplicar UFW en el manager restringido a la red del lab
   (puertos 22, 443, 1514, 1515) y re-evaluar el SCA.

---

## Aprendizajes

<!-- Rellenar con lo que fuiste entendiendo. Ejemplos: -->
- Diferencia entre un evento registrado (nivel bajo) y una alerta de ataque
  (correlación de múltiples eventos).
- Auto-registro de agentes vs. asistente del panel: ambos terminan en el mismo
  comando; el registro real lo hace el agente contra el puerto 1515.
- Mapeo de eventos a MITRE ATT&CK para hablar el idioma del adversario.

---

## Tecnologías

`Proxmox VE` · `Wazuh 4.14` · `Ubuntu Server 24.04` · `Kali Linux` ·
`MITRE ATT&CK` · `CIS Benchmarks` · `SSH` · `Hydra`
