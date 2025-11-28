class Nodo:
    def __init__(self, ip):
        self.ip = ip
        self.izquierda = None
        self.derecha = None
    
class ArbolLista:
    def __init__(self):
        self.raiz = None

    def insertar(self, ip):
        if self.raiz is None:
            self.raiz = Nodo(ip) 
        else:
            self._insertar_recursivo(self.raiz, ip)

    def _insertar_recursivo(self, nodo_actual, ip):
        if ip < nodo_actual.ip:
            if nodo_actual.izquierda is None:
                nodo_actual.izquierda = Nodo(ip)
            else:
                self._insertar_recursivo(nodo_actual.izquierda, ip)
        elif ip > nodo_actual.ip:
            if nodo_actual.derecha is None:
                nodo_actual.derecha = Nodo(ip)
            else:
                self._insertar_recursivo(nodo_actual.derecha, ip)

    def buscar(self, ip):
        return self._buscar_recursivo(self.raiz, ip)

    def _buscar_recursivo(self, nodo_actual, ip):
        if nodo_actual is None:
            return False
        if ip == nodo_actual.ip:
            return True
        elif ip < nodo_actual.ip:
            return self._buscar_recursivo(nodo_actual.izquierda, ip)
        else:
            return self._buscar_recursivo(nodo_actual.derecha, ip)