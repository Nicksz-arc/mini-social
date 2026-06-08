import os
import secrets
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, flash, abort
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from flask_bcrypt import Bcrypt
from werkzeug.utils import secure_filename

# Inicialização do App Flask
app = Flask(__name__)
app.config['SECRET_KEY'] = secrets.token_hex(16) # Chave segura para sessões

# Configurações do Banco de Dados SQLite
basedir = os.path.abspath(os.path.dirname(__file__))
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(basedir, 'database.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Configuração de Uploads de Imagem
app.config['UPLOAD_FOLDER'] = os.path.join(basedir, 'static', 'uploads')
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024 # Limite de 5MB por imagem
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# Extensões
db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = "Por favor, faça login para acessar esta página."
login_manager.login_message_category = "warning"

# --- MODELOS DO BANCO DE DADOS ---

# Tabela de Associação para Seguidores (Many-to-Many)
follows = db.Table('follows',
    db.Column('follower_id', db.Integer, db.ForeignKey('user.id')),
    db.Column('followed_id', db.Integer, db.ForeignKey('user.id'))
)

class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(20), unique=True, nullable=False)
    password_hash = db.Column(db.String(60), nullable=False)
    bio = db.Column(db.String(150), default='')
    profile_pic = db.Column(db.String(255), default='default') # 'default' gerará um avatar no frontend

    posts = db.relationship('Post', backref='author', lazy=True, cascade="all, delete-orphan")
    likes = db.relationship('Like', backref='user', lazy=True, cascade="all, delete-orphan")
    comments = db.relationship('Comment', backref='user', lazy=True, cascade="all, delete-orphan")

    followed = db.relationship(
        'User', secondary=follows,
        primaryjoin=(follows.c.follower_id == id),
        secondaryjoin=(follows.c.followed_id == id),
        backref=db.backref('followers', lazy='dynamic'), lazy='dynamic'
    )

    def follow(self, user):
        if not self.is_following(user):
            self.followed.append(user)

    def unfollow(self, user):
        if self.is_following(user):
            self.followed.remove(user)

    def is_following(self, user):
        return self.followed.filter(follows.c.followed_id == user.id).count() > 0

class Post(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    image_file = db.Column(db.String(255), nullable=False)
    caption = db.Column(db.String(500), nullable=False)
    date_posted = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    
    likes = db.relationship('Like', backref='post', lazy=True, cascade="all, delete-orphan")
    comments = db.relationship('Comment', backref='post', lazy=True, cascade="all, delete-orphan")

class Like(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    post_id = db.Column(db.Integer, db.ForeignKey('post.id'), nullable=False)

class Comment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    text = db.Column(db.String(200), nullable=False)
    date_posted = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    post_id = db.Column(db.Integer, db.ForeignKey('post.id'), nullable=False)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# Criação das tabelas antes da primeira requisição
with app.app_context():
    db.create_all()

# --- FUNÇÕES AUXILIARES ---
def save_picture(form_picture):
    random_hex = secrets.token_hex(8)
    _, f_ext = os.path.splitext(form_picture.filename)
    picture_fn = random_hex + f_ext
    picture_path = os.path.join(app.config['UPLOAD_FOLDER'], picture_fn)
    form_picture.save(picture_path)
    return picture_fn

# --- ROTAS ---

@app.route("/", methods=['GET'])
@login_required
def feed():
    # Mostra as publicações mais recentes de todos os usuários (Feed global)
    posts = Post.query.order_by(Post.date_posted.desc()).all()
    return render_template('feed.html', posts=posts)

@app.route("/register", methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('feed'))
    if request.method == 'POST':
        username = request.form.get('username').strip()
        password = request.form.get('password')
        
        if User.query.filter_by(username=username).first():
            flash('Este nome de usuário já está em uso.', 'error')
        elif not username.isalnum():
            flash('O nome de usuário deve conter apenas letras e números.', 'error')
        else:
            hashed_pw = bcrypt.generate_password_hash(password).decode('utf-8')
            user = User(username=username, password_hash=hashed_pw)
            db.session.add(user)
            db.session.commit()
            flash('Conta criada com sucesso! Você já pode entrar.', 'success')
            return redirect(url_for('login'))
    return render_template('register.html')

@app.route("/login", methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('feed'))
    if request.method == 'POST':
        username = request.form.get('username').strip()
        password = request.form.get('password')
        user = User.query.filter_by(username=username).first()
        if user and bcrypt.check_password_hash(user.password_hash, password):
            login_user(user, remember=True)
            return redirect(url_for('feed'))
        else:
            flash('Login falhou. Verifique seu usuário e senha.', 'error')
    return render_template('login.html')

@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

@app.route("/profile/<username>")
@login_required
def profile(username):
    user = User.query.filter_by(username=username).first_or_404()
    return render_template('profile.html', user=user)

@app.route("/settings", methods=['GET', 'POST'])
@login_required
def settings():
    if request.method == 'POST':
        current_user.bio = request.form.get('bio', '')
        
        new_password = request.form.get('new_password')
        if new_password:
            current_user.password_hash = bcrypt.generate_password_hash(new_password).decode('utf-8')

        if 'profile_pic' in request.files:
            pic = request.files['profile_pic']
            if pic.filename != '':
                pic_name = save_picture(pic)
                current_user.profile_pic = pic_name

        db.session.commit()
        flash('Seu perfil foi atualizado!', 'success')
        return redirect(url_for('profile', username=current_user.username))
    return render_template('settings.html')

@app.route("/post/new", methods=['POST'])
@login_required
def new_post():
    if 'image' not in request.files:
        flash('Erro ao enviar imagem.', 'error')
        return redirect(url_for('feed'))
    
    file = request.files['image']
    caption = request.form.get('caption', '').strip()
    
    if file.filename == '':
        flash('Você precisa selecionar uma imagem para postar.', 'error')
        return redirect(url_for('feed'))

    pic_name = save_picture(file)
    post = Post(image_file=pic_name, caption=caption, author=current_user)
    db.session.add(post)
    db.session.commit()
    flash('Sua foto foi publicada!', 'success')
    return redirect(url_for('feed'))

@app.route("/post/<int:post_id>/delete", methods=['POST'])
@login_required
def delete_post(post_id):
    post = Post.query.get_or_404(post_id)
    if post.author != current_user:
        abort(403) # Apenas o autor pode deletar
    db.session.delete(post)
    db.session.commit()
    flash('Publicação excluída.', 'success')
    return redirect(request.referrer or url_for('feed'))

@app.route("/post/<int:post_id>/like", methods=['POST'])
@login_required
def like_post(post_id):
    post = Post.query.get_or_404(post_id)
    like = Like.query.filter_by(user_id=current_user.id, post_id=post_id).first()
    if like:
        db.session.delete(like) # Descurtir
    else:
        new_like = Like(user_id=current_user.id, post_id=post_id) # Curtir
        db.session.add(new_like)
    db.session.commit()
    return redirect(request.referrer or url_for('feed'))

@app.route("/post/<int:post_id>/comment", methods=['POST'])
@login_required
def comment_post(post_id):
    post = Post.query.get_or_404(post_id)
    text = request.form.get('text', '').strip()
    if text:
        comment = Comment(text=text, user_id=current_user.id, post_id=post_id)
        db.session.add(comment)
        db.session.commit()
    return redirect(request.referrer or url_for('feed'))

@app.route("/comment/<int:comment_id>/delete", methods=['POST'])
@login_required
def delete_comment(comment_id):
    comment = Comment.query.get_or_404(comment_id)
    if comment.user != current_user:
        abort(403)
    db.session.delete(comment)
    db.session.commit()
    return redirect(request.referrer or url_for('feed'))

@app.route("/follow/<username>", methods=['POST'])
@login_required
def follow(username):
    user = User.query.filter_by(username=username).first_or_404()
    if user == current_user:
        flash('Você não pode seguir a si mesmo.', 'warning')
        return redirect(url_for('profile', username=username))
    
    if current_user.is_following(user):
        current_user.unfollow(user)
    else:
        current_user.follow(user)
    db.session.commit()
    return redirect(url_for('profile', username=username))

@app.route("/search")
@login_required
def search():
    query = request.args.get('q', '')
    users = User.query.filter(User.username.ilike(f'%{query}%')).all() if query else []
    return render_template('search.html', users=users, query=query)

@app.route("/<username>/followers")
@login_required
def followers(username):
    user = User.query.filter_by(username=username).first_or_404()
    return render_template('user_list.html', users=user.followers.all(), title=f"Seguidores de {user.username}")

@app.route("/<username>/following")
@login_required
def following(username):
    user = User.query.filter_by(username=username).first_or_404()
    return render_template('user_list.html', users=user.followed.all(), title=f"Quem {user.username} segue")

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)