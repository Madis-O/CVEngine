import jinja2
def preview_email(request):
    body = request.form['template']
    env = jinja2.Environment()
    return env.from_string(body).render()
