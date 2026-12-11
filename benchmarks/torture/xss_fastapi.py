#Xss_fastapi.py  Torture: FastAPI responses
# A returned str/dict is JSON (application/json), never rendered as HTML. HTMLResponse is.
import html
from typing import Annotated

from fastapi import APIRouter, FastAPI, Path, Query
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel

app = FastAPI()
router = APIRouter()


class Comment(BaseModel):
    author: str
    stars: int


@app.get("/a")
def a(q: str = ""):
    return f"<p>{q}</p>"  # SAFE:xss


@app.get("/b")
def b(q: str = ""):
    return HTMLResponse(f"<p>{q}</p>")  # BAD:xss


@app.get("/c")
def c(q: str = ""):
    return HTMLResponse("<p>" + html.escape(q) + "</p>")  # SAFE:xss


@app.get("/d")
def d(q: str = ""):
    return PlainTextResponse(q)  # SAFE:xss


@app.get("/e")
def e(q: str = ""):
    return JSONResponse({"q": q})  # SAFE:xss


@app.get("/f/{item_id}")
def f(item_id: int):
    return HTMLResponse(f"<p>{item_id}</p>")  # SAFE:xss


@app.get("/g/{item_id}")
def g(item_id: Annotated[int, Path()]):
    return HTMLResponse(f"<p>{item_id}</p>")  # SAFE:xss


@app.get("/h/{name}")
async def h(name: str):
    return HTMLResponse(f"<h1>{name}</h1>")  # BAD:xss


@app.post("/i")
def i(c: Comment):
    return HTMLResponse(f"<p>{c.author}</p>")  # BAD:xss


@app.post("/j")
def j(c: Comment):
    return HTMLResponse(f"<p>{c.stars} stars</p>")  # SAFE:xss


@router.get("/k")
def k(q: Annotated[str, Query()] = ""):
    return HTMLResponse(content="<b>" + q + "</b>")  # BAD:xss


@app.get("/l")
def l_view(q: str = ""):
    return {"echo": q}  # SAFE:xss
