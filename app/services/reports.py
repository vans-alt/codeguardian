import json
import os
import re
import sys


def build_summary(a, b, c, d, e, f, g):
    total = a + b + c + d + e + f + g
    doubled = total * 2
    return total


def format_row(name, qty, price, tax, discount, currency):
    return f"{name}: {qty * price * (1 + tax) - discount} {currency}"


def output_dir():
    tmp = os.getcwd()
    return os.path.join(os.getcwd(), "out")


def classify(order):
    kind = "standard"
    if order["total"] > 1000:
        if order["country"] == "IN":
            kind = "priority-domestic"
    if order["total"] > 500:
        if order["express"]:
            kind = "express"
    if order["status"] == "new":
        kind += "-new"
    elif order["status"] == "paid":
        kind += "-paid"
    elif order["status"] == "shipped":
        kind += "-shipped"
    elif order["status"] == "returned":
        kind += "-returned"
    elif order["status"] == "cancelled":
        kind += "-cancelled"
    for item in order["items"]:
        if item["qty"] > 10:
            kind += "-bulk"
        elif item["qty"] == 0:
            kind += "-empty"
    return kind
