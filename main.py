import time
import random
import mysql.connector
from cola import cola  
from metodosNumericos import interpolacion_lagrange, regla_trapecio
from arbol import ArbolLista

# --- CONFIGURACIÓN ---
db_config = {
    'host': 'localhost',
    'user': 'root',
    'password': 'xxxxxxx', 
    'database': 'Proyecto'
}

# Inicializamos las Estructuras de Datos
buffer_trafico = cola(5)       # Cola para análisis temporal
blacklist = ArbolLista()   # Árbol Binario para la Blacklist

def guardar_ataque_bd(ip, volumen, tipo):
    try:
        conn = mysql.connector.connect(**db_config)
        cursor = conn.cursor()
        query = "INSERT INTO logs_ataques (ip_origen, volumen_datos, tipo_alerta) VALUES (%s, %s, %s)"
        cursor.execute(query, (ip, volumen, tipo))
        conn.commit()
        cursor.close()
        conn.close()
        print(f"   └── 💾 Guardado en BD (Daño: {volumen:.2f})")
    except mysql.connector.Error as err:
        print(f"Error BD: {err}")

def guardar_bloqueo_permanente(ip):
    try:
        conn = mysql.connector.connect(**db_config)
        cursor = conn.cursor()
        query = "INSERT IGNORE INTO lista_negra (ip_bloqueada) VALUES (%s)"
        cursor.execute(query, (ip,))
        conn.commit()
        cursor.close()
        conn.close()
        print(f"   🔒 IP {ip} sincronizada en Base de Datos (Lista Negra).")
    except mysql.connector.Error as err:
        print(f"Error BD Bloqueo: {err}")

def generar_paquete(tiempo_actual):
    ip_base = "192.168.1."
    
    bytes_paquete = random.randint(200, 300)
    
    # Probabilidad de ataque
    if random.randint(1, 15) == 10:
        bytes_paquete = random.randint(3000, 6000) 
        
    return {
        'tiempo': tiempo_actual,
        'bytes': bytes_paquete,
        'ip': f"{ip_base}{random.randint(10, 20)}", 
    }

# --- BUCLE PRINCIPAL ---
print("--- 🛡️ SISTEMA IPS: Detección y Bloqueo Activo ---")
print("Estructuras: Cola (Análisis) + Árbol Binario (Blacklist)\n")

conteo_tiempo = 0

try:
    while True:
        # 1. Generar dato
        paquete = generar_paquete(conteo_tiempo)
        ip_actual = paquete['ip']
        
        # --- PASO 1: FILTRO DEL ÁRBOL (IPS) ---
        if blacklist.buscar(ip_actual):
            print(f"[{conteo_tiempo}s] ⛔ IP BLOQUEADA: {ip_actual} intentó conectar. Paquete descartado.")
            conteo_tiempo += 1
            time.sleep(1)
            continue 

        # --- PASO 2: ANÁLISIS MATEMÁTICO (IDS) ---
        buffer_trafico.encolar(paquete)
        
        if buffer_trafico.esta_llena():
            datos_actuales = buffer_trafico.obtener_datos()
            eje_x = [d['tiempo'] for d in datos_actuales]
            eje_y = [d['bytes'] for d in datos_actuales]
            
            # --- PREDICCIÓN CON SUAVIZADO ---
            x_historia = eje_x[:-1] 
            y_raw = eje_y[:-1]
            
            y_historia_suavizada = []
            for valor in y_raw:
                if valor > 1000: y_historia_suavizada.append(250)
                else: y_historia_suavizada.append(valor)
            
            try:
                prediccion = interpolacion_lagrange(x_historia, y_historia_suavizada, conteo_tiempo)
            except:
                prediccion = paquete['bytes'] 

            if prediccion < 0: prediccion = 0

            valor_real = paquete['bytes']
            diferencia = abs(valor_real - prediccion)
            
            # 👇 AQUÍ ESTÁ EL CAMBIO: Agregué 'Predicho' al mensaje
            print(f"[{conteo_tiempo}s] {ip_actual} | Real: {valor_real} | Predicho: {prediccion:.1f} | Diff: {diferencia:.1f}")

            # --- DETECCIÓN ---
            if diferencia > 1500:
                print(f"   🚨 ALERTA: Ataque detectado desde {ip_actual}!")
                
                volumen_total = regla_trapecio(eje_y)
                guardar_ataque_bd(ip_actual, volumen_total, "Bloqueo Automatico")
                
                # BLOQUEO TOTAL
                blacklist.insertar(ip_actual) 
                guardar_bloqueo_permanente(ip_actual)
                print(f"   🔨 LA IP {ip_actual} HA SIDO AÑADIDA A LA LISTA NEGRA (ÁRBOL).")
        
        else:
            print(f"[{conteo_tiempo}s] Recopilando datos... ({len(buffer_trafico.obtener_datos())}/5)")

        conteo_tiempo += 1
        time.sleep(1)

except KeyboardInterrupt:
    print("\n🛑 Detenido.")