# This script will identify the unique IPs
#We used the set variable as it does not accept the duplicates
unique_ips = set()

#read the file
with open("logs.txt", "r") as file:
    for line in file:
        ip = line.strip().split(",")[1]
        unique_ips.add(ip)

print("Total unique IPs are: ", len(unique_ips))
for ip in sorted(unique_ips):
    print(ip)