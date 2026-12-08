from flask import request, render_template
@app.get('/welcome')
def welcome():
    name = request.args.get('name', 'guest')
    return render_template('welcome.html', name=name)
