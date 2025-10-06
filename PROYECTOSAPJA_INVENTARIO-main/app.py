from flask import Flask, render_template,request,redirect, url_for,flash, session #importa de Flask
app =Flask(__name__) #inicializa o instancia
app.secret_key = "clave_secreta"
from flask_mysqldb import MySQL 
import MySQLdb.cursors
from werkzeug.security import generate_password_hash , check_password_hash#importa las funciones de seguridad para encriptar la contraseña

from werkzeug.utils import secure_filename
import os

import secrets
from datetime import datetime, timedelta
import smtplib
from email.mime.text import MIMEText
 
app.config['MYSQL_HOST']= 'localhost' #servidor de base de datos
app.config['MYSQL_USER']= 'root'#usuario por defecto
app.config['MYSQL_PASSWORD']= ''
app.config['MYSQL_DB']= 'sapjaa'

mysql=MySQL(app) #inicializa la conexion a la base de datos

def generate_token(email):
    token = secrets.token_urlsafe(32) # Genera un token seguro
    expiry = datetime.now() + timedelta(hours=1) 
    cur = mysql.connection.cursor()
    cur.execute("UPDATE usuarios SET reset_token = %s, token_expiry = %s WHERE correo = %s", (token, expiry, email))
    mysql.connection.commit()
    cur.close()
    return token

def enviar_correo_resete(email, token):
    enlace = url_for('reset', token=token, _external=True)
    cuerpo=(f"""Para restablecer su contraseña, haga clic en el siguiente enlace:
            {enlace}
            Si no solicitó este cambio, ignore este correo electrónico.
            Este enlace es válido por 1 hora""")
    remitente = 'elotakuquelevalevergatodo@gmail.com'
    clave = 'vbpd adre bres hxcc'
    mensaje = MIMEText(cuerpo)
    mensaje['Subject'] = 'Restablecimiento de contraseña'
    mensaje['From'] = 'elotakuquelevalevergatodo@gmail.com'
    mensaje['To'] = email

    server = smtplib.SMTP('smtp.gmail.com', 587)
    server.starttls()
    server.login(remitente, clave)
    server.sendmail(remitente, email, mensaje.as_string())
    server.quit()

@app.route("/") #se define la ruta 
def index(): #funcion
    return render_template("index.html") #usamos render_template para mostrar el archivo html(en este caso el index.html)

@app.route('/login', methods=['GET', 'POST']) #ruta para el login, acepta metodos GET y POST
def login():
    if request.method == 'POST':
        username = request.form['username']
        password_ingresada = request.form['password']

        cur = mysql.connection.cursor()
        cur.execute("""
        SELECT u.id_usuario ,u.nombres,u.password,t.nombre_tipo_usuario
        FROM usuarios u
        JOIN usuario_tipo_usuario ut ON u.id_usuario= ut.id_usuario
        JOIN tipo_usuario t ON ut.id_tipo_usuario = t.id_tipo_usuario
        WHERE u.correo =%s  
        """, (username,))
        usuario = cur.fetchone()
        

        if usuario and check_password_hash(usuario[2], password_ingresada):
            session['usuario'] = usuario[1]
            session['tipo_usuario'] = usuario[3]   # Guarda el nombre del usuario en la sesión
            flash(f"Bienvenido, {usuario[1]}!")

            cur.execute("""
            INSERT INTO registro_login (id_usuario, fecha_login)
            VALUES (%s, NOW())
            """,(usuario[0],))
            mysql.connection.commit()

            cur.close()


            if usuario[3] == 'admin':
                return redirect(url_for('crud'))
            elif usuario[3] == 'usuario':
                return redirect(url_for('index'))
            else:
                flash("Rol de usuario no reconocido")
                return redirect(url_for('login'))
            
        

        else:
            flash("Usuario o contraseña incorrectos")
    return render_template('login.html')

@app.route('/logout') #ruta para el logout
def logout():
    session.clear()  # Limpia la sesión
    flash("Has cerrado sesión exitosamente")
    return redirect(url_for('login'))

@app.route('/registro', methods=['GET', 'POST']) #ruta para el registro, acepta metodos GET y POST
def registro():
    if request.method == 'POST':
        nombres = request.form['nombres']
        apellidos = request.form['apellidos']
        correo = request.form['correo']
        password = request.form['password']
        hash = generate_password_hash(password)

        cur = mysql.connection.cursor() #crea un cursor para ejecutar consultas
        try:
            cur.execute("""INSERT INTO usuarios (nombres, apellidos, correo, password) VALUES (%s, %s, %s, %s)""", (nombres, apellidos, correo, hash))
            mysql.connection.commit() #confirma los cambios en la base de datos


            cur.execute("SELECT id_usuario FROM usuarios WHERE correo = %s", (correo,))
            nuevo_usuario = cur.fetchone()

            cur.execute("INSERT INTO usuario_tipo_usuario (id_usuario, id_tipo_usuario) VALUES (%s, %s)", (nuevo_usuario[0], 2)) # Asigna el rol de 'usuario' (id 2) al nuevo usuario
            mysql.connection.commit()

            flash ("su usuario ha sido registrado exitosamente")
            return redirect(url_for('login'))
        except:
            flash("este corrreo ya esta registrado")
        finally:
            cur.close()
            
            
    return render_template('registro.html')

@app.route ('/olvidarc', methods=['GET', 'POST']) #ruta para olvidar la contraseña, acepta metodos GET y POST
def olvidarc():
    if request.method == 'POST':
        email = request.form['email']
        cur = mysql.connection.cursor()
        cur.execute("SELECT id_usuario FROM usuarios WHERE correo= %s", (email,))
        existe = cur.fetchone()
        cur.close()
       

        if not existe:
            flash("El correo electrónico no está registrado")
            return redirect(url_for('olvidarc'))
        
        token = generate_token(email)
        enviar_correo_resete(email, token)
        flash("Se ha enviado un enlace de restablecimiento de contraseña a su correo electrónico")
        return redirect(url_for('login'))
    return render_template('olvidarc.html')


@app.route('/reset/<token>', methods=['GET', 'POST'])
def reset(token):
    cur = mysql.connection.cursor()
    cur.execute("SELECT id_usuario, token_expiry FROM usuarios WHERE reset_token = %s", (token,))
    usuario = cur.fetchone()
    cur.close()

    if not usuario or datetime.now() > usuario[1]:
        flash("El enlace de restablecimiento de contraseña es inválido o ha expirado")
        return redirect(url_for('olvidarc'))

    if request.method == 'POST':
        nueva_password = request.form.get('nueva_password')
        if not nueva_password:
            flash("Debes ingresar la nueva contraseña")
            return render_template('reiniciar.html', token=token)
        hash_nueva_password = generate_password_hash(nueva_password)

        cur = mysql.connection.cursor()
        cur.execute("UPDATE usuarios SET password = %s, reset_token = NULL, token_expiry = NULL WHERE id_usuario = %s", (hash_nueva_password, usuario[0]))
        mysql.connection.commit()
        cur.close()

        flash("Su contraseña ha sido restablecida exitosamente")
        return redirect(url_for('login'))

    return render_template('reiniciar.html', token=token)

# CRUD de usuarios
@app.route('/crud')
def crud():
    if 'usuario' not in session:
        flash("Por favor, inicia sesión para acceder a esta página.")
        return redirect(url_for('login'))
    
    elif session.get('tipo_usuario') != 'admin':
        flash("No tienes permiso para acceder a esta página.")
        return redirect(url_for('index'))

    cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor) #para que los resultados se devuelvan como diccionarios o columnas
    cursor.execute("""
        SELECT u.id_usuario, u.nombres, u.apellidos, u.correo, t.nombre_tipo_usuario,ut.id_tipo_usuario
        FROM usuarios u 
        LEFT JOIN usuario_tipo_usuario ut ON u.id_usuario = ut.id_usuario
        LEFT JOIN tipo_usuario t ON ut.id_tipo_usuario = t.id_tipo_usuario
                   
                   """)
    usuarios = cursor.fetchall() #obtiene todos los registros de la tabla usuarios en duplas
    cursor.close()
    return render_template('crud.html', usuarios=usuarios)

#funcion para editar usuarios
@app.route('/actualizar/<int:id>', methods=['POST'])
def actualizar (id):
    nombre=request.form['nombres']
    apellidos=request.form['apellidos']
    correo=request.form['correo']
    rol=request.form['rol']
    

    cursor=mysql.connection.cursor()
    cursor.execute("""UPDATE usuarios SET nombres=%s, apellidos=%s, correo=%s WHERE id_usuario=%s""", (nombre, apellidos, correo, id))
    cursor.execute("SELECT * FROM usuario_tipo_usuario WHERE id_usuario=%s", (id,))
    existe=cursor.fetchone()

    if existe:
        cursor.execute("UPDATE usuario_tipo_usuario SET id_tipo_usuario=%s WHERE id_usuario=%s", (rol, id))
    else:
        cursor.execute("INSERT INTO usuario_tipo_usuario (id_usuario, id_tipo_usuario) VALUES (%s, %s)", (id, rol))
    mysql.connection.commit()
    cursor.close()
    return redirect(url_for('crud'))

#funcion para eliminar usuarios
@app.route('/eliminar/<int:id>')
def eliminar (id):
    cursor=mysql.connection.cursor()
    cursor.execute("DELETE FROM usuarios WHERE id_usuario=%s", (id,))
    mysql.connection.commit()
    cursor.close()
    flash("Usuario eliminado exitosamente")
    return redirect(url_for('crud'))



@app.route('/inventario')
def inventario():
    if 'tipo_usuario' not in session or session['tipo_usuario'] != 'admin':
        flash("No tienes permiso para acceder a esta página.")
        return redirect(url_for('login'))
    cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
    cursor.execute("SELECT * FROM productos")
    productos= cursor.fetchall()
    cursor.close()
    return render_template('inventario.html',productos=productos)#muestra los productos en inventario

@app.route('/agregar_producto', methods=['GET','POST'])
def agregar_producto():

    if 'tipo_usuario' not in session or session['tipo_usuario'] != 'admin':
        flash("No tienes permiso para acceder a esta página.")
        return redirect(url_for('login'))


    if request.method == 'POST':
        nombre = request.form['nombre']
        descripcion = request.form['descripcion']
        cantidad = request.form['cantidad']
        precio = request.form['precio']
        imagen = request.files['imagen']


        
        filename = secure_filename(imagen.filename)
        imagen.save(os.path.join('static/uploads', filename))
        

        cursor = mysql.connection.cursor()
        cursor.execute("""INSERT INTO productos (nombre_producto, descripcion, cantidad, precio, imagen) 
                       VALUES (%s, %s, %s, %s, %s)
                       """,(nombre, descripcion, cantidad, precio, filename))
        mysql.connection.commit()
        cursor.close()

        flash("Producto agregado exitosamente")
        return redirect(url_for('inventario'))
    
    return render_template('agregar_producto.html')

#funcion para eliminar productos
@app.route('/eliminarproducto/<int:id>')
def eliminarproducto (id):
    cursor=mysql.connection.cursor()
    cursor.execute("DELETE FROM productos WHERE id_producto=%s", (id,))
    mysql.connection.commit()
    cursor.close()
    flash("producto eliminado exitosamente")
    return redirect(url_for('inventario'))


@app.route('/actualizarproducto/<int:id>', methods=['POST'])
def actualizarproducto(id):
    nombre=request.form['nombre']
    precio=request.form['precio']
    descripcion=request.form['descripcion']
    cantidad=request.form['cantidad']
    imagen=request.files['imagen']

    cursor=mysql.connection.cursor()

    if imagen and imagen.filename != '':
        filename= secure_filename(imagen.filename)
        imagen.save(os.path.join('static/uploads', filename))

        cursor.execute("""UPDATE productos SET nombre_producto=%s, precio=%s, descripcion=%s, cantidad=%s, imagen=%s WHERE id_producto=%s""", (nombre, precio, descripcion, cantidad, filename, id))

    else:
        cursor.execute("""UPDATE productos SET nombre_producto=%s, precio=%s, descripcion=%s, cantidad=%s WHERE id_producto=%s""", (nombre, precio, descripcion, cantidad, id))

    mysql.connection.commit()
    cursor.close()
    flash("Producto actualizado exitosamente")
    return redirect(url_for('inventario'))
        


if __name__ =="__main__": #verifica si el archivo se ejecuta directamente
    app.run(port=5000,debug=True) #permite ver errores detalladamente y recarga e servidor automaticamente cunado se hacen cambios