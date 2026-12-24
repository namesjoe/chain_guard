"""Write one module per package with the imports real code uses: make_typical.py OUT_DIR LABELS_JSON"""
import json
import sys
from pathlib import Path

T = """requests|from requests.adapters import HTTPAdapter; import requests; requests.Session()
urllib3|import urllib3; urllib3.PoolManager()
boto3|import boto3; boto3.session.Session()
botocore|import botocore.session, botocore.client, botocore.credentials
numpy|import numpy.linalg, numpy.random, numpy.fft, numpy.testing
pandas|import pandas as pd; pd.DataFrame({'a':[1]}); import pandas.io.parquet, pandas.testing
scipy|import scipy.stats, scipy.optimize, scipy.sparse, scipy.signal
scikit-learn|import sklearn.linear_model, sklearn.ensemble, sklearn.model_selection, sklearn.datasets
matplotlib|import matplotlib.pyplot
pillow|from PIL import Image, ImageDraw, ImageFont, ImageFilter
setuptools|from setuptools import setup, find_packages; import setuptools.command.build_ext, pkgutil
packaging|import packaging.version, packaging.requirements, packaging.tags
python-dateutil|import dateutil.parser, dateutil.tz, dateutil.relativedelta
rich|import rich.console, rich.progress, rich.table, rich.traceback
tqdm|from tqdm.auto import tqdm
pygments|import pygments.lexers, pygments.formatters; from pygments.lexers import PythonLexer
flask|from flask import Flask; Flask('x')
werkzeug|import werkzeug.serving, werkzeug.debug, werkzeug.security
django|import django.conf, django.db.models, django.http, django.urls, django.core.management
djangorestframework|import rest_framework.serializers, rest_framework.status
fastapi|from fastapi import FastAPI; import fastapi.testclient; FastAPI()
starlette|import starlette.applications, starlette.middleware.cors, starlette.staticfiles
uvicorn|import uvicorn.config, uvicorn.main, uvicorn.server
gunicorn|import gunicorn.app.wsgiapp, gunicorn.arbiter
pydantic|from pydantic import BaseModel, Field, EmailStr
pydantic-settings|from pydantic_settings import BaseSettings
httpx|import httpx; httpx.Client()
anyio|import anyio.to_thread, anyio._backends._asyncio
aiohttp|import aiohttp.web, aiohttp.client
cryptography|import cryptography.fernet, cryptography.x509, cryptography.hazmat.primitives.asymmetric.rsa
cffi|from cffi import FFI; FFI()
pyjwt|import jwt.algorithms
paramiko|import paramiko.client, paramiko.agent
sqlalchemy|import sqlalchemy.orm, sqlalchemy.dialects.postgresql, sqlalchemy.dialects.sqlite
alembic|import alembic.config, alembic.command, alembic.op
psycopg2-binary|import psycopg2.extras, psycopg2.pool
pymongo|from pymongo import MongoClient; import gridfs, bson.json_util
redis|import redis.asyncio, redis.cluster
celery|from celery import Celery, shared_task, Task; Celery('x'); import celery.app.task, celery.result
kombu|from kombu import Connection, Queue, Exchange
docker|import docker.client, docker.errors
kubernetes|import kubernetes.client, kubernetes.config, kubernetes.watch
python-dotenv|from dotenv import load_dotenv, find_dotenv
gitpython|from git import Repo
pytest|import _pytest.config, _pytest.monkeypatch, pytest
coverage|import coverage.control, coverage.cmdline
black|import black.linegen, blib2to3.pgen2.driver
mypy|import mypy.api, mypy.build
ruff|import ruff
jsonschema|import jsonschema.validators, jsonschema.cli
lxml|import lxml.etree, lxml.html, lxml.objectify
beautifulsoup4|from bs4 import BeautifulSoup; BeautifulSoup('<a>', 'lxml')
openpyxl|from openpyxl import Workbook, load_workbook; import openpyxl.styles
psutil|import psutil; psutil.Process()
virtualenv|import virtualenv.run, virtualenv.discovery
wheel|import wheel, wheel.wheelfile
openai|from openai import OpenAI, AsyncOpenAI; import openai.types.chat
anthropic|from anthropic import Anthropic, AsyncAnthropic; import anthropic.types
tiktoken|import tiktoken.core, tiktoken.registry, tiktoken.load
networkx|import networkx.algorithms, networkx.drawing, networkx.readwrite
nltk|import nltk.tokenize, nltk.corpus, nltk.stem
sympy|import sympy.abc, sympy.solvers, sympy.plotting
joblib|from joblib import Parallel, delayed, Memory
pyarrow|import pyarrow.parquet, pyarrow.dataset, pyarrow.compute, pyarrow.fs
protobuf|import google.protobuf.message, google.protobuf.json_format, google.protobuf.descriptor_pb2
grpcio|import grpc, grpc.aio
sentry-sdk|import sentry_sdk.integrations.logging, sentry_sdk.integrations.flask, sentry_sdk.client
typer|import typer; typer.Typer()
click|import click.testing, click.shell_completion
jinja2|from jinja2 import Environment, FileSystemLoader; import jinja2.sandbox""".splitlines()
out, labels = Path(sys.argv[1]), {}
for line in T:
    name, code = line.split("|", 1)
    root = out / name
    root.mkdir(parents=True, exist_ok=True)
    (root / f"use_{name.replace('-', '_')}.py").write_text(code + "\n")
    labels[name] = "clean"
Path(sys.argv[2]).write_text(json.dumps(labels))
