# Ataque-DTP-Vlan-Hopping

<img width="654" height="276" alt="image" src="https://github.com/user-attachments/assets/edfcc30b-66cc-4465-95dc-13ea7e5fda80" />

**LABORATORIO DE NETWORKING**

**DTP VLAN Hopping — Interfaz Acceso a Trunk**

_Documentación Técnica Profesional_

**Heldry Terrero**

Matrícula: 2025-0719

Materia: Seguridad de Redes

Fecha: Junio 2026

  
  

# Aviso de Uso Responsable

|   |
|---|
|**⚠  AVISO IMPORTANTE — LEA ANTES DE UTILIZAR ESTE MATERIAL**<br><br>Este proyecto fue desarrollado únicamente con fines educativos, académicos y de<br><br>laboratorio controlado, en el marco de la asignatura Seguridad de Redes del ITLA.<br><br>Los scripts, comandos y técnicas documentadas SOLO deben ejecutarse en:<br><br>   • Simuladores: PNetLab, GNS3, EVE-NG<br><br>   • Laboratorios internos de práctica académica bajo supervisión docente<br><br>   • Redes virtuales propias con autorización explícita<br><br>QUEDA ESTRICTAMENTE PROHIBIDO:<br><br>   • Usar este material en redes públicas, corporativas o de terceros sin autorización.<br><br>   • Interceptar, alterar o interrumpir comunicaciones sin consentimiento.<br><br>   • Aplicar estas técnicas con fines maliciosos o fraudulentos.<br><br>El uso indebido puede constituir un delito conforme a las leyes de ciberseguridad<br><br>de la República Dominicana y tratados internacionales vigentes.<br><br>El autor no se responsabiliza por el uso indebido de este material.|

  
  

# 1. Objetivo del Laboratorio

Explotar el protocolo DTP (Dynamic Trunking Protocol) de Cisco para negociar un enlace trunk con el switch desde un puerto de acceso, logrando convertir la interfaz de acceso del atacante en una interfaz trunk que tenga visibilidad sobre todas las VLANs de la red.

# 2. Objetivo del Script

Enviar paquetes DTP Desirable fabricados manualmente para que el switch SW2 negocie automáticamente un enlace trunk con el atacante. Una vez establecido el trunk, el script envía frames 802.1Q con doble etiqueta (VLAN Hopping) para alcanzar VLANs a las que el atacante no tiene acceso directo.

# 3. Información del Script

|**Campo**|**Valor**|
|---|---|
|Nombre archivo|HeldryTerrero_2025-0719_DTP_P1.py|
|Estudiante|Heldry Terrero|
|Matrícula|2025-0719|
|Materia|Seguridad de Redes|
|Interfaz|eth0 (default)|
|Plataforma|PNetLab — Kali Linux|
|Versión|2.0 (fixes TLV lengths, modo promiscuo)|

# 4. Requisitos

## 4.1 Software

•        Python 3.7 o superior

•        Scapy 2.4.3: sudo apt install python3-scapy -y

•        Kali Linux con interfaz eth0 conectada al switch SW2

•        Privilegios root (sudo)

  
  
  

## 4.2 Configuración del Switch (ANTES del ataque)

**El puerto del atacante en SW2 debe estar en modo dynamic desirable para que acepte la negociación DTP:**

SW2(config)# interface ethernet 0/1

SW2(config-if)# switchport mode dynamic desirable

SW2(config-if)# switchport access vlan 1

SW2(config-if)# no shutdown

## 4.3 Red

|**Dispositivo**|**IP**|**Interfaz**|**Rol**|
|---|---|---|---|
|Router|20.25.7.1/24|e0/0|Gateway|
|SW1|20.25.7.2/24|VLAN 1|VTP Server|
|SW2|20.25.7.3/24|VLAN 1|VTP Client|
|Víctima (Win7)|20.25.7.10/24|e0|Víctima|
|Atacante (Kali)|20.25.7.100/24|eth0|Atacante|

# 5. Parámetros del Script

|**Parámetro**|**Descripción**|**Default**|
|---|---|---|
|-i / --iface|Interfaz de red|eth0|
|-c / --count|Paquetes DTP Desirable a enviar|15|
|--interval|Intervalo entre paquetes (seg)|0.3|
|--hop|Ejecutar VLAN Hopping después de negociar trunk|False|
|--outer-vlan|VLAN nativa para doble etiqueta|1|
|--inner-vlan|VLAN objetivo para VLAN Hopping|10|
|--src-ip|IP del atacante|20.25.7.100|
|--dst-ip|IP destino en VLAN objetivo|20.25.7.10|

# 6. Paso a Paso — Ejecución

|   |
|---|
|**Paso a Paso — Ejecucion del Ataque**<br><br>Paso 1: Verificar que SW2 puerto e0/1 está en modo dynamic desirable.<br><br>Paso 2: En Kali ejecutar (solo DTP para negociar trunk):<br><br>Paso 3:   sudo python3 HeldryTerrero_2025-0719_DTP_P1.py<br><br>Paso 4: Esperar 10-15 segundos para que el switch procese la negociación.<br><br>Paso 5: Verificar en SW2: show interfaces ethernet 0/1 switchport<br><br>Paso 6: Si el modo es trunk, ejecutar con VLAN Hopping:<br><br>Paso 7:   sudo python3 HeldryTerrero_2025-0719_DTP_P1.py --hop --inner-vlan 10<br><br>Paso 8: Verificar en Wireshark que los frames llegaron a VLAN 10.|

**Comandos de ejecución:**

# Solo negociar trunk

sudo python3 HeldryTerrero_2025-0719_DTP_P1.py

# Negociar trunk + VLAN Hopping hacia VLAN 10

sudo python3 HeldryTerrero_2025-0719_DTP_P1.py --hop --inner-vlan 10

# Enviar más paquetes DTP

sudo python3 HeldryTerrero_2025-0719_DTP_P1.py -c 30

# 7. Funcionamiento Técnico

## 7.1 Fase 1 — Negociación DTP

El script construye paquetes DTP Desirable manualmente con los siguientes TLVs (Type-Length-Value):

•        TLV 0x0001 Domain: dominio VTP vacío

•        TLV 0x0002 Status: 0x03 = Desirable (quiero ser trunk)

•        TLV 0x0003 DTP Type: 0xa5 = ISL + 802.1Q

•        TLV 0x0004 Neighbor: MAC del atacante

Los paquetes se encapsulan en Ethernet → LLC (DSAP/SSAP 0xAA) → SNAP (OUI Cisco, code 0x2004) y se envían a la MAC multicast DTP 01:00:0c:cc:cc:cc.

## 7.2 Fase 2 — VLAN Hopping (doble etiqueta 802.1Q)

Una vez el puerto está en modo trunk, se envían frames con dos etiquetas 802.1Q. El switch elimina la etiqueta outer (VLAN nativa 1) y reenvía el frame con la etiqueta inner hacia la VLAN objetivo, permitiendo al atacante alcanzar VLANs segregadas.

# 8. Verificación del Ataque

|   |
|---|
|**Comandos para confirmar el ataque en el switch**<br><br>SW2# show interfaces ethernet 0/1 trunk<br><br>SW2# show interfaces ethernet 0/1 switchport<br><br>SW2# show dtp interface ethernet 0/1<br><br>Resultado esperado cuando el ataque funciona:<br><br>  Administrative Mode: trunk<br><br>  Operational Mode: trunk<br><br>  Encapsulation: 802.1Q|

# 9. Contramedidas

**La forma más efectiva es deshabilitar DTP explícitamente en todos los puertos de usuario:**

SW2(config)# interface ethernet 0/1

SW2(config-if)# switchport mode access          ! Modo fijo, no negocia

SW2(config-if)# switchport nonegotiate          ! Deshabilitar DTP completamente

SW2(config-if)# switchport access vlan 1

SW2(config-if)# spanning-tree portfast

|   |
|---|
|**¿Por qué funciona la contramedida?**<br><br>switchport nonegotiate desactiva el protocolo DTP en ese puerto.<br><br>Sin DTP activo, el switch ignora todos los paquetes DTP que reciba.<br><br>El puerto permanece en modo access sin importar lo que envíe el atacante.<br><br>Solo los puertos trunk explícitos (mode trunk) deben conectar switches.|

# 10. Conclusión

El ataque DTP VLAN Hopping demuestra que los protocolos de negociación automática de Cisco como DTP representan un riesgo cuando los puertos de usuario no están correctamente configurados. El simple comando switchport nonegotiate en todos los puertos de acceso elimina completamente este vector de ataque. En redes de producción, ningún puerto de usuario debería tener DTP habilitado.  
  
Link del Video de YouTube: [https://youtu.be/Cwf-xICAGnc](https://youtu.be/Cwf-xICAGnc)  
  
Link del GitHub: [https://github.com/HeldryRoot/Ataque-DTP-Vlan-Hopping.git](https://github.com/HeldryRoot/Ataque-DTP-Vlan-Hopping.git)  
  

**Heldry Terrero — Matrícula: 2025-0719 — Seguridad de Redes — Junio 2026**
