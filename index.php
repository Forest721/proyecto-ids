<?php
// --- 1. PROCESAMIENTO DE DATOS (BACKEND) ---
// Nos conectamos antes de mostrar nada HTML para poder guardar/borrar
$conn = new mysqli("localhost", "root", "72179288Alan.", "Proyecto");
if ($conn->connect_error) die("Error de conexión");

// A) Lógica para AGREGAR IPs
if ($_SERVER["REQUEST_METHOD"] == "POST") {
    $ip = $_POST['ip'];
    $tipo = $_POST['tipo']; // 'blanca' o 'negra'
    $desc = isset($_POST['desc']) ? $_POST['desc'] : ''; // Solo para whitelist

    if (!empty($ip)) {
        if ($tipo == 'blanca') {
            $stmt = $conn->prepare("INSERT IGNORE INTO lista_blanca (ip_segura, descripcion) VALUES (?, ?)");
            $stmt->bind_param("ss", $ip, $desc);
            $stmt->execute();
        } elseif ($tipo == 'negra') {
            $stmt = $conn->prepare("INSERT IGNORE INTO lista_negra (ip_bloqueada) VALUES (?)");
            $stmt->bind_param("s", $ip);
            $stmt->execute();
        }
        // Recargamos la página para limpiar el formulario
        header("Location: index.php");
        exit();
    }
}

// B) Lógica para BORRAR IPs
if (isset($_GET['borrar_id']) && isset($_GET['tabla'])) {
    $id = $_GET['borrar_id'];
    $tabla = $_GET['tabla'];
    
    // Validación de seguridad simple
    if ($tabla == 'lista_blanca' || $tabla == 'lista_negra') {
        $stmt = $conn->prepare("DELETE FROM $tabla WHERE id = ?");
        $stmt->bind_param("i", $id);
        $stmt->execute();
    }
    header("Location: index.php");
    exit();
}
?>

<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta http-equiv="refresh" content="10">
    <title>🛡️ Centro de Comando IDS</title>
    <style>
        body { background-color: #0d1117; color: #c9d1d9; font-family: 'Segoe UI', monospace; padding: 20px; }
        .grid-container { display: grid; grid-template-columns: 2fr 1.2fr; gap: 20px; }
        
        h1 { text-align: center; color: #58a6ff; margin-bottom: 20px; text-transform: uppercase; letter-spacing: 2px;}
        h2 { border-bottom: 1px solid #30363d; padding-bottom: 10px; margin-top: 0; }
        
        /* Tablas */
        table { width: 100%; border-collapse: collapse; background-color: #161b22; margin-bottom: 15px; }
        th, td { padding: 10px; text-align: left; border-bottom: 1px solid #30363d; font-size: 0.9em; }
        th { background-color: #21262d; color: #8b949e; }
        
        /* Paneles */
        .panel { background: #161b22; padding: 15px; border-radius: 10px; border: 1px solid #30363d; margin-bottom: 20px; }
        
        /* Formularios */
        .form-control {
            background: #0d1117; border: 1px solid #30363d; color: white; padding: 5px; margin-right: 5px;
        }
        .btn { cursor: pointer; padding: 5px 10px; border: none; border-radius: 4px; font-weight: bold; }
        .btn-green { background: #238636; color: white; }
        .btn-red { background: #da3633; color: white; }
        .btn-del { background: #da3633; color: white; padding: 2px 6px; text-decoration: none; font-size: 0.8em; border-radius: 3px;}
        
        .badge-red { background: #82071e; color: #ffc9c9; padding: 2px 8px; border-radius: 10px; font-size: 0.8em;}
        .badge-green { background: #238636; color: #e6ffec; padding: 2px 8px; border-radius: 10px; font-size: 0.8em;}
        .alerta { color: #ff7b72; font-weight: bold; }
    </style>
</head>
<body>

<h1>🛡️ Panel de Control IDS</h1>

<div class="grid-container">
    
    <div class="panel">
        <h2 style="color: #79c0ff;">🚨 Registro de Ataques</h2>
        <table>
            <thead>
                <tr><th>Hora</th><th>IP Origen</th><th>Daño</th><th>Detalles</th></tr>
            </thead>
            <tbody>
                <?php
                $sql = "SELECT * FROM logs_ataques ORDER BY id DESC LIMIT 8";
                $result = $conn->query($sql);
                if ($result->num_rows > 0) {
                    while($row = $result->fetch_assoc()) {
                        echo "<tr>";
                        echo "<td>" . substr($row["fecha"], 11) . "</td>";
                        echo "<td class='alerta'>" . $row["ip_origen"] . "</td>";
                        echo "<td>" . number_format($row["volumen_datos"], 0) . "</td>";
                        echo "<td>" . $row["tipo_alerta"] . "</td>";
                        echo "</tr>";
                    }
                } else { echo "<tr><td colspan='4'>Sin amenazas.</td></tr>"; }
                ?>
            </tbody>
        </table>
    </div>

    <div>
        
        <div class="panel" style="border-top: 3px solid #ff7b72;">
            <h2 style="color: #ff7b72;">⛔ Blacklist (Bloqueados)</h2>
            
            <form method="POST" style="margin-bottom: 10px;">
                <input type="hidden" name="tipo" value="negra">
                <input type="text" name="ip" class="form-control" placeholder="IP a Bloquear" required>
                <button type="submit" class="btn btn-red">Bloquear</button>
            </form>

            <table>
                <thead><tr><th>IP</th><th>Acción</th></tr></thead>
                <tbody>
                    <?php
                    $sql = "SELECT * FROM lista_negra ORDER BY id DESC LIMIT 5";
                    $result = $conn->query($sql);
                    while($row = $result->fetch_assoc()) {
                        echo "<tr>";
                        echo "<td style='color:#ff7b72'>" . $row["ip_bloqueada"] . "</td>";
                        // Botón de borrar con enlace ?borrar_id=X
                        echo "<td><a href='?borrar_id=".$row['id']."&tabla=lista_negra' class='btn-del'>Quitar</a></td>";
                        echo "</tr>";
                    }
                    ?>
                </tbody>
            </table>
        </div>

        <div class="panel" style="border-top: 3px solid #3fb950;">
            <h2 style="color: #3fb950;">🛡️ Whitelist (Amigos)</h2>
            
            <form method="POST" style="margin-bottom: 10px;">
                <input type="hidden" name="tipo" value="blanca">
                <input type="text" name="ip" class="form-control" placeholder="IP Segura" required style="width: 100px;">
                <input type="text" name="desc" class="form-control" placeholder="Descripción" style="width: 100px;">
                <button type="submit" class="btn btn-green">Autorizar</button>
            </form>

            <table>
                <thead><tr><th>IP / Desc</th><th>Acción</th></tr></thead>
                <tbody>
                    <?php
                    $sql = "SELECT * FROM lista_blanca ORDER BY id DESC";
                    $result = $conn->query($sql);
                    while($row = $result->fetch_assoc()) {
                        echo "<tr>";
                        echo "<td style='color:#3fb950'>" . $row["ip_segura"] . "<br><small style='color:#8b949e'>".$row['descripcion']."</small></td>";
                        echo "<td><a href='?borrar_id=".$row['id']."&tabla=lista_blanca' class='btn-del'>Quitar</a></td>";
                        echo "</tr>";
                    }
                    ?>
                </tbody>
            </table>
            <small style="color: #8b949e;">* Reinicia el script de Python si cambias la Whitelist.</small>
        </div>

    </div>
</div>

</body>
</html>
<?php $conn->close(); ?>