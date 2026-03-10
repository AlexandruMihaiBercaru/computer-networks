# inspiratie : https://github.com/EmilHernvall/dnsguide/tree/master (capitolele 4 si 5)
from scapy.all import *
from scapy.layers.dns import DNS, DNSRR, DNSQR
import socket
import datetime

# ip-ul pentru root server-ul a.root-servers.net (authoriative name server pentru root zone)
ROOT_NS = '198.41.0.4'


def getDomenii():
    lista_domenii = []
    '''
        Salvez intr-o lista toate domeniile (sub forma de string-uri)
        pe care trebuie sa le blochez (pentru care trebuie sa intorc adresa 0.0.0.0)
    '''
    f = open("lista_domenii.txt")
    linii = f.read().split("\n")
    for linie in linii:
        if linie[0] != '#':
            lista_domenii.append(linie.split(" ")[1])
    return lista_domenii


# DNS ruleaza pe UDP
simple_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, proto=socket.IPPROTO_UDP)
# pornesc socket-ul pe portul 53 (specific DNS)
IP_ADDR = '0.0.0.0' # asculta pe taote interfetele
PORT = 53 
simple_udp.bind((IP_ADDR, PORT))


def lookup(qname_, qtype_, server):
    '''
    Aceasta functie efectueaza o singura interogare pentru name serverul curent (la care am ajuns in recursie).
    Name server-ul raspunde cu un pachet DNS, care poate contine IP-ul domeniului cautat in answer section, sau daca nu,
    contine in Authoriative Section maparea domeniului la owner-ul sau, iar in additional section, A-records pentru name servere
    '''
    # trebuie sa verific ce tip de adresa ip am (ipv4 sau ipv6)
    adresa = server[0]
    if "." in adresa: # contine punct, deci este ipv4
        udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, proto=socket.IPPROTO_UDP)
        # fac bind pe un alt port pentu a comunica cu name server-ul curent (pun un port random)
        udp_socket.bind((IP_ADDR, 0))
    else:
        udp_socket = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, proto=socket.IPPROTO_UDP)
        udp_socket.bind(("", 0))

    # definesc un pachet care contine query-ul pasat ca parametru (creez un pachet nou)
    question = DNSQR(qname = qname_, qtype = qtype_) # incapsulez query-ul (domain name-ul)
    dns_query = DNS(
        id = 1234,           # setez eu un ID?
        qr = 0,              # 0 pt query
        aa = 0,              # Authoritative Answer
        rcode = 0,           # 0 = nicio eroare
        qd = [question],     # obiectul de tip DNSQR
    )

    # trimit pachetul catre server
    if "." in adresa:
        udp_socket.sendto(bytes(dns_query), server)
    else:
        udp_socket.sendto(bytes(dns_query), (adresa, 53, 0, 0))

    # captez raspunsul la query-ul trimis de minse, iar raspunsul o sa il folosesc mai departe
    raspuns, _ = udp_socket.recvfrom(65535)
    print("GOT RESPONSE FOR LOOKUP!")

    # inchid socket-ul (ca sa nu am probleme)
    udp_socket.close()
    return raspuns


def get_rr_info(rr_type):
    """
    Extrag o lista de tupluri de forma (rrname, type, rdata), care 
    corespunde unui Resoucre record dintr-o anumita categorie (answer, authoriative sau additional)
    """
    rr_list = []
    for rr in rr_type:
        if rr is None:
            break
        rdata_str = None
        rrname_str = rr.rrname.decode("utf-8") if isinstance(rr.rrname, bytes) else str(rr.rrname)
        if hasattr(rr, 'rdata'):
            rdata_str = rr.rdata.decode("utf-8") if isinstance(rr.rdata, bytes) else str(rr.rdata)
        rr_list.append((rrname_str, rr.type, rdata_str))
    
    return rr_list


def rezolva_domeniu(dns):
    found = False
  
    print(f'Primit pachet DNS cu {dns.nscount} ns, {dns.arcount} aditionale, {dns.ancount} raspunsuri, {dns.qdcount} queries')
 
    ns_records = get_rr_info(dns.ns)
    additional_records = get_rr_info(dns.ar)

    # memorez ip-urile pentru name servers care apar in glue records (additional records de tip A)
    ns_cu_ipv4 = {}
    ns_cu_ipv6 = {}
    for rr in additional_records:
        if rr[1] == 1: # daca este A record 
            ns_cu_ipv4[rr[0]] = rr[2] # cheie = string cu name server-ul, valoare = ip-ul
        if rr[1] == 28: # daca este AAAA record
            ns_cu_ipv6[rr[0]] = rr[2]
    
    for rec in ns_records:
        # domain-ul este pe pozitia 2 in tuplu
        if rec[2] in ns_cu_ipv4:
            found = True
            print("Gasit 1 name server matching in glue records")
            return ns_cu_ipv4[rec[2]], True

    for rec in ns_records:
        if rec[2] in ns_cu_ipv6:
            found = True
            print("Gasit 1 name sserver matching cu o adresa IPv6")
            return ns_cu_ipv6[rec[2]], True
    if not found:
        print("N-am gasit name server matching :(")
        print(f"RECORDU CU NS:{ns_records[0]}")
        # iau primul name server din authoriative list si INCERC SA IL REZOLV!!!!
        return ns_records[0][2], False

    
def resolve_ns_name(ns_name, incoming_request_id):
    ns_resp = recursive_lookup(ns_name.encode(), 1, ROOT_NS, incoming_request_id)
    return ns_resp.an[0].rdata


def recursive_lookup(qname, qtype, ns, incoming_request_id):
    while True:
        print(f"Attempt lookup for type: {qtype}, domain: {qname.decode('utf-8')}, using name server: {ns}")
        # trimitem un query catre name server-ul curent, trebuie pe port 53 (ca sa fie de tip DNS)
        # practic intrebam acest nameserver daca stie sa ne rezolve domain name-ul (vedem in functie de ce informatii a pus in raspuns)
        server = (ns, 53)
        # apelez o metoda separata care imi efectueaza o interogare catre ns curent
        raspuns = lookup(qname, qtype, server)
        
        # daca (prin aburd) nu primim inapoi niciun raspuns => return SERVFAIL
        if not raspuns:
            dns_error = DNS(id=incoming_request_id, qr=1, rcode=2)  # SERVFAIL
            return dns_error
        packet = DNS(raspuns)
        dns = packet.getlayer(DNS)


        if dns is not None and dns.opcode == 0:
            ans = dns.ancount # numarul de records din Answer section
            if ans: # daca exista cel putin un answer record, inseamna ca pachetul dns este bun (yupy),
                # daca answer section intoarce un record de tip CNAME, trebuie sa rezolv pentru el
                
                are_cname = False
                answers = dns.an
                for ans in answers:
                    if ans.type == 5:
                        # de obicei este un singur cname record
                        an_rec, are_cname = ans, True
                # daca nu are cname => gata!
                if not are_cname:        
                    print('FOUND IP')
                    dns.id = incoming_request_id
                    return dns   # deci il putem pasa clientului care a facut request-ul initial
                else:
                    print("UPS. Are cname")
                    print(an_rec)
                    print(an_rec.rdata)
                    pachet_cname_rsp = recursive_lookup(an_rec.rdata, qtype, ROOT_NS, incoming_request_id) # rezolv cname-ul
                    
                    # ajung direct la IP-ul pe care il cautam
                    dns.an = list(pachet_cname_rsp.an)
                                        
                    dns.id = incoming_request_id
                    return dns
            else:
                '''Daca nu exista answer records, vad daca exista macar un NS record in authoriative records (daca nu => SERVFAIL)
                '''
                authoriative = dns.ns
                are_ns = False
                for nsv in authoriative:
                    if nsv.type == 2:
                        are_ns = True
                if not are_ns: # daca nu are cel putin un NS record, atunci cerere invalida
                    dns.rcode = 2 #SERVFAIL
                    print("SERVFAIL")
                    return dns  

             # daca nu exista answer record, trebuie sa caut un domeniu authoriative pentru domain name-ul din query-ul initial
             # "mergand in jos pe arbore"
            ipnou, solved = rezolva_domeniu(dns)
            if solved:
                ns = ipnou
                continue
            else:
                ans_ip = resolve_ns_name(ipnou, incoming_request_id)
                ns = ans_ip # acutalizez ns
                continue # ma intorc la inceputul loop-ului si interoghez pt ns-ul curent
            

def main():
    '''
        Pentru fiecare cerere de tip DNS captata de server-ul meu, trimit inapoi un raspuns: fie 0.0.0.0 daca 
        domeniul din request este unul care trebuie filtrat, sau trimit un raspuns care contine ip-ul asociat domain name-ului din request
    '''
    lista_domenii_filtrate = getDomenii()
    # print(f'Domenii de blocat:{len(lista_domenii_filtrate)}')
    # print(lista_domenii_filtrate[:5])
    while True:
        request, adresa_sursa = simple_udp.recvfrom(65535)
        # transform sirul de octeti in pachet DNS interpretabil de catre scapy
        packet = DNS(request)
        # extrag layer-ul de DNS
        dns = packet.getlayer(DNS) 
        
        if dns is not None and dns.opcode == 0: # dns QUERY
            print ("got: ")
            print (packet.summary())

            # preiau domain name-ul din query 
            # print(f'Numarul de queries: {dns.qdcount}')
            domain_name = dns.qd.qname.decode("utf-8")
            print(domain_name)
            print(f'Cerere de tipul:{dns.qd.qtype}')
            # daca este un domeniu pe care vreau sa il blochez(apare in lista, dar fara punct la final), ii dau reply la 0.0.0.0
            # filtrez si cererile dns care au query type 65
            
            if domain_name[:-1] in lista_domenii_filtrate or dns.qd.qtype == 65: #or dns.qd.qtype == 28:
                
                reply = DNSRR(      # DNS Reply
                    rrname=dns.qd.qname, # for question
                    ttl=330,             # DNS entry Time to Live
                    type="A",            # Address record
                    rclass="IN",
                    rdata='0.0.0.0')     # found at IP: 0.0.0.0 :)
                    
                dns_response = DNS(
                                id = packet[DNS].id, # DNS replies must have the same ID as requests
                                qr = 1,              # 1 for response, 0 for query 
                                aa = 0,              # Authoritative Answer
                                rcode = 0,           # 0, nicio eroare http://www.networksorcery.com/enp/protocol/dns.htm#Rcode,%20Return%20code
                                qd = packet.qd,      # request-ul original
                                an = reply           # obiectul de reply (answer section)
                                )         
                print('response:')
                print (dns_response.summary())

                # trimit inapoi raspunsul
                simple_udp.sendto(bytes(dns_response), adresa_sursa)

                # aflu ip-ul ca sa pot afla statistici despre el
                if dns.qd.qtype != 65:
                    get_ip_domeniu_blocat(dns)
            
            # rezolv recursiv domeniul
            else:
                print("Nu trebuie filtrat")
                incoming_request_id = packet[DNS].id
                question_name, question_type = dns.qd.qname, dns.qd.qtype
                result = recursive_lookup(question_name, question_type, ROOT_NS, incoming_request_id)
                if result:
                    result.id = incoming_request_id
                    result.qr = 1  # 1 pentru response
                    result.ra = 1  # activez recursion available
                    result.qd = packet.qd  # trimit question-ul original
                    result.qdcount = 1
                    
                    print(f"TRIMIT {result.ancount} RASPUNSURI")
                    if result.an:
                        print(f"RASPUNS: {result.an[0].rdata}")
                    # print(result.summary())
                    simple_udp.sendto(bytes(result), adresa_sursa)

def get_ip_domeniu_blocat(pachet_dns):
    file = open('ip_blocat.csv', 'a')
    qname, qtype = pachet_dns.qd.qname, pachet_dns.qd.qtype
    pachet_rezultat = recursive_lookup(qname, qtype, ROOT_NS, 1) # pun un id fake
    raspunsuri = pachet_rezultat.an
    for ans in raspunsuri:
        if ans.type == 1: 
            ip_blocat = str(ans.rdata)
            crt_time = str(datetime.datetime.now())
            file.write(qname.decode()+","+ip_blocat+","+crt_time+"\n")
    file.close()


if __name__ == '__main__':
    try:
        
        main()
    except KeyboardInterrupt:
        print("interrupted...")
        
        simple_udp.close()