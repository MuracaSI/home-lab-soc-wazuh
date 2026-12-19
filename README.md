# Home Lab – SOC con Wazuh sobre Proxmox

Laboratorio de detección y respuesta (Blue Team) montado sobre Proxmox VE.
Despliega un SIEM (Wazuh) que monitoriza un endpoint Linux en una red aislada,
detecta un ataque real de fuerza bruta SSH lanzado desde Kali y **bloquea
automáticamente** la IP atacante mediante una regla de correlación propia.

> **Estado:** Fase 1 y Fase 2 completadas — cadena completa ataque → detección → respuesta.

---

## Arquitectura

Red de laboratorio aislada (`vmbr1`, `10.10.10.0/24`) sobre un nodo Proxmox,
con salida a internet por NAT a través del Wi-Fi del host.

```
        +------------------- Proxmox VE (MF-Lab) -------------------+
        |                 bridge vmbr1 10.10.10.1/24                |
        |                                                          |
        |  +----------------+   +----------------+   +-----------+ |
        |  | Wazuh Manager  |<--| Víctima Ubuntu |   |   Kali    | |
        |  | 10.10.10.110   |   | 10.10.10.120   |<--| 10.10.10.50| |
        |  | SIEM 4.14.8    |   | agente + SSH   |   | atacante  | |
        |  +----------------+   +----------------+   +-----------+ |
        |                         ^                      |         |
        |                         +------ ataque SSH ----+         |
        +----------------------------------------------------------+
                 Kali (VirtualBox, modo puente) — cable al Minisforum
```

| Componente | IP | Rol | SO / Versión |
|---|---|---|---|
| Proxmox VE | 192.168.1.2 | Hipervisor | PVE 9.2 |
| Wazuh Manager | 10.10.10.110 | SIEM (all-in-one) | Ubuntu 24.04 / Wazuh 4.14.8 |
| Víctima | 10.10.10.120 | Endpoint monitorizado | Ubuntu 24.04 / agente 4.14.8 |
| Kali | 10.10.10.50 | Atacante | Kali Linux (VirtualBox, bridged) |

**Convención de direccionamiento:** el ID de la VM en Proxmox coincide con el
último octeto de su IP (VM 110 → .110, VM 120 → .120).

---

## Fase 1 – Despliegue del SIEM y el endpoint

### Wazuh Manager
- Instalación all-in-one (manager + indexer + dashboard) con el script oficial.
- Acceso al panel por túnel SSH desde fuera de la red del lab:
  ```
  ssh -L 8443:10.10.10.110:443 root@192.168.1.2   # -> https://localhost:8443
  ```

### Endpoint víctima
- Ubuntu Server en `vmbr1`, IP estática `10.10.10.120`, OpenSSH habilitado.
- Agente Wazuh auto-registrado contra el manager (puerto 1515):
  ```
  sudo WAZUH_MANAGER='10.10.10.110' WAZUH_AGENT_NAME='victima-ubuntu' \
       dpkg -i ./wazuh-agent_4.14.8-1_amd64.deb
  sudo systemctl enable --now wazuh-agent
  ```

![Agente victima-ubuntu Active en el panel](images/01-agente-activo.png)

### Detecciones de base (generadas durante el propio montaje)

| Evento | Regla | Nivel | MITRE ATT&CK |
|---|---|---|---|
| Fallo de autenticación en consola | 2501 | 5 | – |
| Escalada de privilegios con `sudo` | 5402 | 3 | T1548.003 |
| Evaluación CIS Benchmark (SCA) del endpoint | SCA | – | – |

![Alerta 2501 – FAILED LOGIN](images/02-login-fallido-2501.png)
![Alerta 5402 – sudo to ROOT (T1548.003)](images/03-sudo-root-5402.png)

Escaneo SCA contra CIS Ubuntu 24.04: 279 controles, **~50%** superados en la
víctima (~47% en el manager). Da una línea base de hardening priorizada.

![Escaneo SCA / CIS](images/04-sca-cis-victima.png)

---

## Fase 2 – Ataque, detección y respuesta

### Red: conectar el atacante

Kali corre en VirtualBox con el adaptador en **modo puente** sobre la tarjeta
Ethernet del PC, cableada al Minisforum. Así queda directamente en
`10.10.10.0/24` (IP estática `10.10.10.50`) y alcanza a la víctima.

![Kali en modo puente (VirtualBox)](images/05-virtualbox-bridge.png)
![Conectividad de Kali al lab](images/06-kali-red-ping.png)

### Ataque (desde Kali)

**1. Reconocimiento con Nmap** — identificar el servicio objetivo:
```
nmap -sV 10.10.10.120        # -> 22/tcp open ssh OpenSSH 9.6p1
```
![Reconocimiento Nmap](images/07-nmap-recon.png)

**2. Fuerza bruta SSH con Hydra** contra un diccionario:
```
hydra -l victima -P pass.txt ssh://10.10.10.120 -V -t 4
```
![Diccionario de ataque](images/08-hydra-wordlist.png)
![Credencial comprometida](images/09-hydra-cracked.png)

### Detección (desde Wazuh)

La fuerza bruta con éxito dispara una alerta de **nivel 12** que resume toda la
brecha en un solo evento: *"Multiple authentication failures followed by a
success"*, con la IP atacante (`10.10.10.50`) y la cuenta comprometida.

| Señal | Regla / Nivel | MITRE ATT&CK |
|---|---|---|
| Fallos SSH individuales (ráfaga) | 5760 / 5 | T1110.001 |
| Fuerza bruta con éxito | nivel 12 | T1110 (Brute Force) + T1078 (Valid Accounts) |

![Alerta de fuerza bruta con éxito (nivel 12)](images/10-wazuh-bruteforce-alert.png)
![Resumen de severidad en el dashboard](images/11-wazuh-overview.png)
![Ráfaga de fallos SSH (regla 5760)](images/12-wazuh-ssh-failures.png)

### Respuesta automática (Active Response)

Objetivo: que el SIEM **bloquee solo** la IP atacante al detectar la fuerza
bruta, usando `firewall-drop` (iptables) sobre el agente víctima.

Como el ruleset por defecto no generaba una alerta de fuerza bruta a partir de
los fallos individuales sin un login exitoso, se escribió una **regla de
correlación propia** (detection engineering) en `local_rules.xml`:

```xml
<rule id="100100" level="10" frequency="6" timeframe="120">
  <if_matched_sid>5760</if_matched_sid>
  <same_source_ip />
  <description>SSH brute force: multiples fallos desde la misma IP.</description>
  <mitre><id>T1110</id></mitre>
  <group>authentication_failures,</group>
</rule>
```

Y el Active Response apuntando a esa regla en `ossec.conf`:
```xml
<active-response>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>100100</rules_id>
  <timeout>120</timeout>
</active-response>
```
![Regla propia 100100 + Active Response](images/13-regla-custom-100100.png)

**Resultado:** al repetir el ataque, Hydra se corta a mitad (intento 12 de 25)
y el ping posterior a la víctima falla al 100% — Kali queda bloqueada 120 s.
![Ataque cortado y bloqueo confirmado (ping 100% loss)](images/14-bloqueo-confirmado.png)

Visto desde el SIEM: alertas de `active_response` (`wazuh-execd`) con la IP
bloqueada `10.10.10.50`.
![Alerta de Active Response](images/15-active-response-alert.png)

---

## Troubleshooting / Lecciones aprendidas

- **El Active Response no bloqueaba al principio.** Estaba configurado sobre la
  regla 5712, pero en esta versión de Wazuh los fallos SSH llegan como regla
  **5760** y esa correlación no se disparaba sin un login exitoso. Lección:
  **verificar qué regla dispara realmente** antes de conectar una respuesta
  automática, en vez de asumir el ID del manual.
- **La solución fue escribir una regla propia** en lugar de depender del ID
  interno (que cambia entre versiones). Esto es *detection engineering*: definir
  "6 fallos del mismo origen en 120 s = fuerza bruta" y actuar sobre ello.
- **Un SIEM registra, no juzga:** el mismo `sudo` o el mismo login puede ser
  legítimo o malicioso. Interpretar el contexto es el trabajo del analista.
- **Apuntar el bloqueo a un fallo individual (5760) sería un error:** bloquearía
  a un usuario legítimo que se equivoca de contraseña una vez. La correlación
  por frecuencia evita ese falso positivo.

---

## Próximos pasos

- Endurecer el manager con UFW restringido a la red del lab (22, 443, 1514, 1515).
- Añadir un segundo endpoint (Windows + Active Directory) y detectar ataques de credenciales.
- Integrar MITRE ATT&CK navigator con las técnicas ya detectadas (T1110, T1078, T1548.003).

---

## Tecnologías

`Proxmox VE` · `Wazuh 4.14` · `Ubuntu Server 24.04` · `Kali Linux` ·
`Hydra` · `Nmap` · `MITRE ATT&CK` · `CIS Benchmarks` · `iptables` · `SSH`
