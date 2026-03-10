import socket
import folium
import webbrowser
import time
import requests

# Functie care primeste un IP si un token si returneaza informatii despre IP
# API: https://ipinfo.io/developers
def info_despre_ip(ip, token):
    url = f"https://ipinfo.io/{ip}/json"
    headers = {
        'Authorization': f'Bearer {token}'
    }
    ans = requests.get(url, headers=headers)
    if ans.status_code == 200:
        data_loc = ans.json()
        return {
            'IP': data_loc.get('ip'),
            'HOSTNAME': data_loc.get('hostname'),
            'COUNTRY': data_loc.get('country'),
            'REGION': data_loc.get('region'),
            'CITY': data_loc.get('city'),
            'LOCATION': data_loc.get('loc')
        }
    else:
        return {"error": "Unable to fetch data"}

# socket de UDP
udp_send_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, proto=socket.IPPROTO_UDP)

# socket RAW pentru ICMP
icmp_recv_socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
icmp_recv_socket.settimeout(5)

def traceroute(ip, port, token, eticheta_locatie, nume_regiune, rezultate, hop_toate_locatiile):
    TTL = 1
    hop_maxim = 30
    rezultate_trace = []
    hop_locatii = []

    my_ip = socket.gethostbyname(socket.gethostname())
    rezultate_trace.append(f"----- Traceroute from {eticheta_locatie.upper()} to {nume_regiune.upper()} ({ip}) -----")
    rezultate_trace.append(f"Started from: {my_ip}\n")
    while TTL <= hop_maxim:
        udp_send_sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, TTL)
        udp_send_sock.sendto(b'salut', (ip, port))

        incercari = 3
        succes = False

        for incercare in range(incercari):
            try:
                data, addr = icmp_recv_socket.recvfrom(65535)
                succes = True
                break
            except socket.timeout:
                print(f"Timeout {incercare + 1}/{incercari} pentru hop {TTL}")

        if succes:
            hop_info = f"Hop {TTL}: {addr[0]}"
            rezultate_trace.append(hop_info + '\n')
            print(hop_info)

            if len(data) >= 21:
                ip_info = info_despre_ip(addr[0], token)
                for key, value in ip_info.items():
                    if value:
                        rezultate_trace.append(f"{key}: {value}")
                print(ip_info)

                if 'LOCATION' in ip_info and ip_info['LOCATION']:
                    loc = ip_info['LOCATION'].split(',')
                    hop_locatii.append((float(loc[0]), float(loc[1])))

            if addr[0] == ip:
                rezultate_trace.append("Destination reached!\n")
                print("Destination reached!")
                break

        else:
            info_timeout = f"Hop {TTL}: Timeout după {incercari} încercări"
            rezultate_trace.append(info_timeout)
            print(info_timeout)
            # except socket.timeout:
            #     info_timeout = f"Hop {TTL}: Timeout"
            #     .append(info_timeout)
            #     print(info_timeout)
            # except Exception as e:
            #     eroare_informatie = f"Error receiving ICMP packet: {str(e)}"
            #     rezultate_trace.append(eroare_informatie)
            #     print(eroare_informatie)
            #     print(traceback.format_exc())
            #     break
            TTL += 1

    rezultate.extend(rezultate_trace)
    hop_toate_locatiile[nume_regiune] = hop_locatii

def map_traceroute(hop_toate_locatiile, my_location):
    traceroute_map = folium.Map(location=my_location, zoom_start=3)
    folium.Marker(location=my_location, popup="Your Location", icon=folium.Icon(color='green')).add_to(traceroute_map)

    colors = {
        "china": "red",
        "africa": "blue",
        "australia": "purple"
    }

    for region, locations in hop_toate_locatiile.items():
        if not locations:
            continue
        for i, loc in enumerate(locations):
            folium.Marker(location=loc, popup=f"{region.capitalize()} Hop {i + 1}",
                          icon=folium.Icon(color=colors.get(region, "gray"))).add_to(traceroute_map)
        folium.PolyLine([my_location] + locations, color=colors.get(region, "black"), weight=2.5, opacity=0.8).add_to(traceroute_map)

    map_file = "traceroute_map_combined.html"
    traceroute_map.save(map_file)
    print(f"Harta a fost salvată: {map_file}")
    time.sleep(1)
    webbrowser.open(map_file)

if __name__ == "__main__":
    token = "0e3718ee8560e9"

    eticheta_locatie = "acasa"

    targets = {
        "china": socket.gethostbyname("www.baidu.cn"),
        "africa": socket.gethostbyname("www.gov.za"),
        "australia": socket.gethostbyname("www.abc.net.au")
    }

    rezultate = []
    hop_toate_locatiile = {}

    for region, ip in targets.items():
        print(f"\n--- Traceroute către {region.upper()} ({ip}) ---")
        traceroute(ip, 80, token, eticheta_locatie, region, rezultate, hop_toate_locatiile)

    # Salvez tot într-un fișier comun
    with open("traceroute_all.txt", "a") as f:
        f.write(f"\n\n======= EXECUȚIE DIN LOCAȚIA: {eticheta_locatie.upper()} =======\n")
        for line in rezultate:
            f.write(line + "\n")
    print("Fișierul traceroute_all.txt a fost salvat.")

    # Generez harta
    my_location = (44.4508, 26.0196)
    map_traceroute(hop_toate_locatiile, my_location)



#-----------------------------------------------------------------------------------------------------------------------
# Pentru a intelege conceptul de traceroute, am folosit urmatoarele surse:
# https://en.wikipedia.org/wiki/Traceroute
# https://www.thousandeyes.com/learning/glossary/traceroute
# https://www.varonis.com/blog/what-is-traceroute
# https://www.youtube.com/watch?v=up3bcBLZS74
# https://www.youtube.com/watch?v=HgYuBN0ZYu0

# Pentru a intelege cum functioneaza ICMP, am folosit urmatoarele surse:
# https://tools.ietf.org/html/rfc792#page-5
# https://en.wikipedia.org/wiki/Internet_Control_Message_Protocol#Header
# https://www.youtube.com/watch?v=xTqtm7-k25o

# Pentru Harta, am folosit urmatoarele surse:
# https://python-visualization.github.io/folium/latest/getting_started.html
# https://www.youtube.com/watch?v=4RnU5qKTfYY

# In plus, am utilizat cursurile de la facultate
# https://github.com/senisioi/computer-networks