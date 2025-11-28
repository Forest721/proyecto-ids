class cola:
    "implementando el constructor de la clase"

    def __init__(self, tamano_maximo):    # el self son como los atributos de la clase 
        self.items = []
        self.tamano_maximo = tamano_maximo

    "implementando los metodos de la clase"


    def encolar(self, item):
        """Agrega un elemento al final. Si se llena, saca el primero (FIFO)"""
        self.items.append(item)
        if len(self.items) > self.tamano_maximo: #compara similar al lista.lenght en java
            self.items.pop(0) # Elimina el más viejo

    def obtener_datos(self):
        return self.items

    def esta_llena(self):
        if(len(self.items) >= self.tamano_maximo):
            return True
        else:
            return False

    def __str__(self):
        return str(self.items)   #el str es para convertir los atributos guardados en self en cadena y mostrarlos