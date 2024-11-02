from dnslib import RR

class DNS01Handler:
    def __init__(self, domains, address):
        self.records = []
        self.challenge_records = []
        self.domains = domains

        for d in domains:
            rec = d + " 60 A " + str(address)
            self.records.append(rec)


    def resolve(self, request, handler):
        reply = request.reply()

        for rec in self.records:
            reply.add_answer(*RR.fromZone(rec))

        for rec in self.challenge_records:
            reply.add_answer(*RR.fromZone(rec))
        
        print(reply)
        return reply


    def setup_challenge(self, token, key_auth):
        for d in self.domains:
            rec = "_acme-challenge." + d + " 60 TXT " + key_auth
            self.challenge_records.append(rec)


    def clean_challenge(self):
        self.challenge_records = []
