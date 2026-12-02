class Metadata():
    def __init__(self, pcap_file) -> None:
        self.capture = pcap_file

    def pcap_summary(self) -> None:
        print("Analysing pcap metadata")
