import sys
import time
from scapy.all import sniff, IP, TCP, UDP
import mysql.connector
from cola import cola  
from metodosNumericos import interpolacion_lagrange, regla_trapecio
from arbol import ArbolLista 

# CONFIGURACIÓN BD 
db_config = {
    'host': 'localhost',
    'user': 'root',
    'password': '72179288Alan.', 
    'database': 'Proyecto'
}

# ESTRUCTURAS 
trafico = cola(10) 
blacklist = ArbolLista()
conteo_paquetes = 0

# 🔥 --- 1. FUNCIÓN: CARGAR LISTA BLANCA (VIPs) --- 🔥
def cargar_whitelist():
    ips_en_memoria = []
    try:
        conn = mysql.connector.connect(**db_config)
        cursor = conn.cursor() #crear un objeto cursor que sirve como intermediario para ejecutar consultas SQL.
        cursor.execute("SELECT ip_segura FROM lista_blanca") #con el cursor.execute se ejecuta la consulta SQL.
        for fila in cursor.fetchall():# cursor.fetchall() recupera los datos de la ultima consulta con execute.
            ips_en_memoria.append(fila[0]) #la tabla lista_blanca de la BD tiene dos columnas (ip_segura, descripcion), por eso fila[0] es la ip segura.
        
        cursor.close() 
        conn.close()
        print(f" Lista Blanca cargada: {len(ips_en_memoria)} IPs seguras ignoradas.")
        return ips_en_memoria
    except mysql.connector.Error as err:   
        print(f"Error cargando Whitelist: {err}")
        return []

# Cargando la lista negra 
def cargar_blacklist_inicial():
    try:
        conn = mysql.connector.connect(**db_config)
        cursor = conn.cursor()
        cursor.execute("SELECT ip_bloqueada FROM lista_negra")
        
        contador = 0
        for fila in cursor.fetchall():
            ip_mala = fila[0]
            blacklist.insertar(ip_mala) # Llenamos el objeto blacklist que es de la clase Árbol Binario
            contador += 1
        
        cursor.close()
        conn.close()
        print(f"⛔ Blacklist cargada: {contador} IPs criminales en el Árbol.")
    except mysql.connector.Error as err:
        print(f"⚠️ Error cargando Blacklist: {err}")

def guardar_ataque_bd(ip, volumen, tipo):
    try:
        conn = mysql.connector.connect(**db_config)
        cursor = conn.cursor()
        query = "INSERT INTO logs_ataques (ip_origen, volumen_datos, tipo_alerta) VALUES (%s, %s, %s)"
        cursor.execute(query, (ip, volumen, tipo))
        conn.commit()
        cursor.close()
        conn.close()
        print(f"   └── 💾 Guardado en BD.")
    except mysql.connector.Error:
        pass

def guardar_bloqueo_permanente(ip):
    try:
        conn = mysql.connector.connect(**db_config)
        cursor = conn.cursor()
        query = "INSERT IGNORE INTO lista_negra (ip_bloqueada) VALUES (%s)"
        cursor.execute(query, (ip,))
        conn.commit()
        cursor.close()
        conn.close()
    except mysql.connector.Error:
        pass

# --- FUNCIÓN CALLBACK FINAL ---
def procesar_paquete(packet):
    global conteo_paquetes # Variable global para contar paquetes
    
    if IP in packet:
        ip_origen = packet[IP].src   #ve si dentro del paquete hay un bloque IP y saca la ip de origen(src)
        
        # 1. FILTRO DE LISTA BLANCA (VIPs)
        if ip_origen in WHITELIST_CACHE:
            print(f"✅ [VIP] Paquete de {ip_origen} ignorado.")
            return 
        
        tamano_bytes = len(packet)
        conteo_paquetes += 1
        
        # 2. FILTRO BLACKLIST (Árbol Binario)
        if blacklist.buscar(ip_origen):
            print(f"⛔ [BLOQUEADO] Paquete de {ip_origen} descartado.")
            return 

        # 3. METER A LA COLA
        dato = {'tiempo': conteo_paquetes, 'bytes': tamano_bytes}
        trafico.encolar(dato)
        
        # 4. ANÁLISIS MATEMÁTICO
        
        if trafico.esta_llena():
            datos = trafico.obtener_datos()
            eje_x = [d['tiempo'] for d in datos]
            eje_y = [d['bytes'] for d in datos]
            
            # --- SUAVIZADO MEJORADO ---
            #evitamos de que los datos de los bytes sean muy altos y distorsionen la prediccion ejem[100 , 200 , 30000 , 150 , 400]
            # el 30000 distorsiona mucho la prediccion asi que lo bajamos a 1000 para que no afecte tanto
            y_suav = []
            for y in eje_y[:-1]:
                if y > 5000: y_suav.append(1000) 
                else: y_suav.append(y)
            
            x_hist = eje_x[:-1]  #esto seria lo mismo a conteo_paquetes -1


            try:
                prediccion = interpolacion_lagrange(x_hist, y_suav, conteo_paquetes)
            except:
                prediccion = 0 

            #  FILTRO DE CORDURA v2.0 
            if prediccion < 0: 
                prediccion = 0
            

            diff = abs(tamano_bytes - prediccion)
            
            print(f"📡 {ip_origen} | Tam: {tamano_bytes} | Pred: {prediccion:.0f} | Dif: {diff:.0f}")

            # 5. DETECCIÓN
            if diff > 1000 and tamano_bytes > 2000: 
                print(f"   🚨 ALERTA REAL: Tráfico anómalo de {ip_origen}")
                
                area_total = regla_trapecio(eje_y)
                trafico_normal_estimado = [prediccion] * len(eje_y)
                area_normal = regla_trapecio(trafico_normal_estimado)
                
                # El "Daño Neto" es el área extra que generó el ataque
                daño_neto = area_total - area_normal
                
                # Si por alguna razón sale negativo (raro), lo dejamos en 0
                if daño_neto < 0: daño_neto = 0
                guardar_ataque_bd(ip_origen, daño_neto, "Trafico Real Anomalo")

                blacklist.insertar(ip_origen)
                guardar_bloqueo_permanente(ip_origen)
                print(f"   🔨 IP {ip_origen} AÑADIDA A BLACKLIST.")

# --- INICIO ---
# --- CARGA INICIAL DE DATOS ---
print("--- 🔄 SINCRONIZANDO CON BASE DE DATOS ---")
WHITELIST_CACHE = cargar_whitelist()
cargar_blacklist_inicial() # llama a la funcion solo para meter los datos en la variable blacklist ya que cuando la creamos esta vacia
print("------------------------------------------")
print("--- 👂 ESCUCHANDO TRÁFICO REAL (SCAPY) ---")
try:
    sniff(prn=procesar_paquete, store=0) #sintaxis de scapy para capturar paquetes en tiempo real
except KeyboardInterrupt:
    print("\n🛑 Monitor detenido.")
except PermissionError:
    print("\n❌ ERROR: Ejecuta con SUDO.")
    #ver la forma que tenga una base da datos de los ultimos 10 ataques que sirvan para guardar en la cola al principio para detectar los primeros paquetes con eficacia 
    #igual mejorar el tema de la interpolacion y la integral de la regla del trapecio 



#como se ve un paquete 
    """
 ###[ Ethernet ]### 
  dst       = a4:bb:6d:4e:12:00   (La MAC de tu tarjeta de red)
  src       = c0:25:a5:88:99:11   (La MAC del Router o del atacante)
  type      = IPv4                (Dice: "Lo que hay adentro es IP")

###[ IP ]### 
  version   = 4
  ihl       = 5
  tos       = 0x0
  len       = 5028                <--- ¡MIRA ESTO! (El tamaño total: 5000 datos + 28 cabeceras)
  id        = 13452
  flags     = DF
  frag      = 0
  ttl       = 64
  proto     = icmp                (Dice: "Lo que hay adentro es ICMP/Ping")
  chksum    = 0x12a5
  src       = 192.168.0.65        <--- IP DEL ATACANTE
  dst       = 192.168.0.46        <--- IP TUYA (VÍCTIMA)

###[ ICMP ]### 
  type      = echo-request        (Esto significa "Solicitud de Ping")
  code      = 0
  chksum    = 0x4d58
  id        = 0x1
  seq       = 0x14

###[ Raw ]### 
  load      = '................................' (Aquí van los 5000 bytes de basura)
    """
    