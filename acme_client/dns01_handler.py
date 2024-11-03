from dnslib import RR

class DNS01Handler:
    def __init__(self, domains, address):
        self.records = []
        self.challenge_records = []
        self.domains = domains
        self.challenge_cond = None

        for d in domains:
            rec = d + " 60 A " + str(address)
            self.records.append(rec)


    def resolve(self, request, handler):
        reply = request.reply()

        for rec in self.records:
            reply.add_answer(*RR.fromZone(rec))

        for rec in self.challenge_records:
            reply.add_answer(*RR.fromZone(rec))

        if self.challenge_cond:
            with self.challenge_cond:
                self.challenge_cond.notify()

        return reply


    def setup_challenge(self, token, key_auth, challenge_cond):
        for d in self.domains:
            rec = "_acme-challenge." + d + " 60 TXT " + key_auth.decode()
            self.challenge_records.append(rec)
        self.challenge_cond = challenge_cond


    def clean_challenge(self):
        self.challenge_records = []
        self.challenge_cond = None
