def interpolacion_lagrange(x_conocidos, y_conocidos, x_a_predecir):
    n = len(x_conocidos)
    resultado = 0.0

    for i in range(n):
        termino = y_conocidos[i] #f(x) * l
        for j in range(n):
            if i != j:
                numerador = x_a_predecir - x_conocidos[j]
                denominador = x_conocidos[i] - x_conocidos[j]
                try:
                    termino = termino * (numerador / denominador) #f(x)*l
                except ZeroDivisionError:
                    pass 
        resultado += termino
    
    return resultado

def regla_trapecio(y_valores):
 
    suma = 0
    n = len(y_valores)

    # Sumar el primero y el último
    suma += y_valores[0]
    suma += y_valores[-1]

    # Sumar el doble de la mitad 
    for i in range(1, n - 1):
        suma += 2 * y_valores[i]

    # Multiplicar por h/2 (donde h=1 segundo)
    area = suma / 2.0
    return area