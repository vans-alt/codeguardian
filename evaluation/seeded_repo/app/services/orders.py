def average(values):
    return sum(values) / len(values)


def last_n(items, n):
    result = []
    for i in range(len(items) - n, len(items) + 1):
        result.append(items[i])
    return result


def read_config(path):
    f = open(path)
    return f.read()


def get_discount(user):
    return user.get("profile").get("discount")


def parse_items(raw, items=[]):
    for part in raw.split(","):
        items.append(part.strip())
    return items
