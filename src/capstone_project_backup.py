from FeatureExtractor import *
import numpy as np
import time
import pandas as pd

# List of devices
devices = ["Cam_1", "Google-Nest-Mini_1", "Lenovo_Bulb_1", "Raspberry_Pi_telnet", "Smart_Clock_1", "Smartphone_1", "Smartphone_2", "SmartTV"]

# List of attack types
attack_types = ["ACK_Flooding", "ARP_Spoofing", "Port_Scanning", "Service_Detection", "SYN_Flooding", "UDP_Flooding"]
other_attacks = ["HTTP_Flooding", "Telnet-brute_Force"]

# List of pcap files (paths)
pcap_file_paths = []

for device in devices:
    for attack_type in attack_types:
        path = "attack_samples/" + device + "/" + attack_type + "_" + device + ".pcap"
        pcap_file_paths.append(path)

for other_attack in other_attacks:
    path = "attack_samples/Raspberry_Pi_telnet/" + other_attack + "_Raspberry_Pi_telnet.pcap"
    pcap_file_paths.append(path)
    
pcap_file_paths.append("attack_samples/Host_Discovery.pcap")
pcap_file_paths.append("benign_samples/whole_week.pcap")

packet_limit = np.Inf #the number of packets to process

def proc_next_packet(feature_extractor):
    # create feature vectors
    feature_vectors = []

    packet_limit = feature_extractor.limit
    for i in range(1, packet_limit + 1):
        feature_vector = feature_extractor.get_next_vector()
        feature_vectors.append(feature_vector)

    return feature_vectors

for i, path in enumerate(pcap_file_paths):
    #packet feature extractor (AfterImage)
    feature_extractor = FE(path,packet_limit)

    # Capture the feature vectors
    feature_vectors = proc_next_packet(feature_extractor)

    # Convert feature vectors to DataFrame
    columns = feature_extractor.get_all_headers()
    new_df = pd.DataFrame(feature_vectors, columns=columns)

    # Write the DataFrame to a CSV file
    if i == 0:
        # For the first iteration, write the DataFrame with header
        new_df.to_csv('samples.csv', index=False, mode='w')
    else:
        # For subsequent iterations, append without header
        new_df.to_csv('samples.csv', index=False, mode='a', header=False)

    print(f"{path}: Completed")
