class _App:
    def get(self, path):
        def deco(fn):
            return fn
        return deco

_app = _App()

class _Req:
    args = {"host": "static"}

request = _Req()

def cmd(host):
    override = request.args.get("host")
    target = host
    os.system("ping -c 1 " + target)
    return "ok"

@_app.get("/ping")
def ping(host):
    return cmd(host)
