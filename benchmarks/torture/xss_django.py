#Xss_django.py  Torture: Django views
# HttpResponse defaults to text/html. Templates autoescape. mark_safe and f-strings into format_html don't.
from django.http import HttpResponse, JsonResponse
from django.shortcuts import render
from django.utils.html import escape, format_html
from django.utils.safestring import mark_safe
from django.views import View


def a(request):
    q = request.GET.get("q", "")
    return HttpResponse(f"<p>{q}</p>")  # BAD:xss


def b(request):
    q = request.GET.get("q", "")
    return HttpResponse(escape(q))  # SAFE:xss


def c(request):
    q = request.GET.get("q", "")
    return HttpResponse(q, content_type="text/plain")  # SAFE:xss


def d(request):
    q = request.GET.get("q", "")
    return JsonResponse({"q": q})  # SAFE:xss


def e(request):
    q = request.GET.get("q", "")
    return render(request, "page.html", {"q": q})  # SAFE:xss


def f(request):
    q = request.GET.get("q", "")
    return render(request, "page.html", {"q": mark_safe(q)})  # BAD:xss


def g(request):
    q = request.GET.get("q", "")
    return HttpResponse(format_html("<p>{}</p>", q))  # SAFE:xss


def h(request):
    q = request.POST.get("q", "")
    return HttpResponse("<p>" + q + "</p>")  # BAD:xss


class Profile(View):
    def get(self, request):
        bio = request.GET.get("bio", "")
        return HttpResponse(f"<div>{bio}</div>")  # BAD:xss
