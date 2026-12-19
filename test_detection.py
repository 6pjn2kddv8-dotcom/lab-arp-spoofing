"""Tests de régression des captures réelles et du décodeur DHCP (fixture en mémoire)."""
import unittest, json
from pathlib import Path
from analyze import analyze, parse_dhcp
ROOT=Path(__file__).resolve().parents[1]
CFG=json.loads((ROOT/'baseline.json').read_text(encoding='utf-8'))
class TestDetection(unittest.TestCase):
    def test_arp(self):
        stats,events=analyze(ROOT.parent/'captures/arp_before.pcap',CFG)
        self.assertEqual(stats['counts']['frames'],1541)
        self.assertEqual(len(events),1499)
        self.assertEqual(sum(e['src_ip']==CFG['resolver'] for e in events),750)
        self.assertEqual(sum(e['src_ip']==CFG['victim'] for e in events),749)
        self.assertEqual(stats['counts'].get('parse_errors',0),0)
    def test_dns(self):
        stats,events=analyze(ROOT.parent/'captures/dns_attack.pcap',CFG)
        self.assertEqual(stats['counts']['frames'],137)
        self.assertEqual(stats['counts']['dns_legitimate_a'],13)
        self.assertEqual(len(events),14)
        self.assertEqual(stats['distinct_dns_transactions'],5)
        self.assertTrue(all(e['type']=='DNS spoofing' for e in events))
        self.assertEqual(stats['counts'].get('parse_errors',0),0)
    def test_dhcp_synthetic_decoder_only(self):
        # Données artificielles, sans émission de paquets ni preuve d'une attaque.
        b=bytearray(240);b[0]=2;b[236:240]=bytes.fromhex('63825363')
        b+=bytes([53,1,2,54,4,172,20,0,66,6,4,172,20,0,66,255])
        self.assertEqual(parse_dhcp(b),{'type':'OFFER','server':'172.20.0.66','dns':['172.20.0.66']})
        self.assertIsNone(parse_dhcp(b[:100]))
if __name__=='__main__':unittest.main(verbosity=2)
