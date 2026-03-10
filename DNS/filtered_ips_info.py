# am folosit API-ul ipinfo.io pentru a gasi companiile de care apartin domeniile
# https://github.com/ipinfo/python 
import ipinfo
import pandas as pd
import matplotlib.pyplot as plt
handler = ipinfo.getHandler(access_token='e4716a4bf87a2c')


original_data = pd.read_csv('ip_blocat.csv')
 
# pastrez doar inreegistrarile cu IP-uri unice
data = original_data.drop_duplicates(subset="ip").values.tolist()

companie_cu_nr_ip = {}
tari = {}
for d in data:
    detalii_ip = handler.getDetails(d[1]) # ip-ul e pe pozitia 1 in lista
    #print(detalii_ip.all)
    companie = detalii_ip.org # compania prefixata cu ASN
    tara = detalii_ip.country
    # o companie poate avea mai multe asn-uri, deci o sa elimin prefixul atunci cand o introduc in dictionar
    companie = companie.split(None, 1)[1] # maxsplit
    if companie not in companie_cu_nr_ip:
        companie_cu_nr_ip[companie] = [d[1]]
    else:
        companie_cu_nr_ip[companie].append(d[1])
    if tara not in tari:
        tari[tara] = 1
    else:
        tari[tara] += 1

print(companie_cu_nr_ip)
print(tari)

df = pd.DataFrame({'companie': companie_cu_nr_ip.keys(), 'nr_ips': [len(ips) for ips in companie_cu_nr_ip.values()]
                  }).sort_values('nr_ips', ascending=False)

# setez index pentru a putea pune numele companiilor pe axa x
df.set_index('companie', inplace=True)

fig, ax = plt.subplots(figsize=(20,9))
df.plot(kind='bar', legend=False, ax=ax, color='green', edgecolor='black')

ax.set_title('IP-uri blocate per companie', fontsize=14)
ax.tick_params(axis='x', rotation = 0)

plt.savefig("companii.jpg", dpi=350)

print(df)

df2 = pd.DataFrame({'cod_tara': list(tari.keys()),
                    'nr_aparitii': [k for k in tari.values()]}).sort_values('nr_aparitii', ascending=False)

df2.set_index('cod_tara', inplace=True)

fig, ax = plt.subplots(figsize=(20,6))
df2.plot(kind='bar', legend=False, ax=ax, color='red', edgecolor='black')

ax.set_title('IP-uri blocate per tara', fontsize=14)
ax.tick_params(axis='x', rotation = 0)

plt.savefig("tari.jpg", dpi=350)


