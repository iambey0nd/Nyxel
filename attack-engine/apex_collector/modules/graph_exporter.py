import json
import os
from pathlib import Path

class GraphExporter:
    """
    Enterprise Upgrade: Threat Intel Graph Mapping.
    Converts flat scraped relationships into Neo4j Cypher scripts and generic JSON-LD
    network graphs to enable visual querying of infrastructure and human intelligence.
    """
    def __init__(self, mission_folder: str):
        self.mission_folder = Path(mission_folder)
        self.cypher_path = self.mission_folder / "MISSION_GRAPH.cypher"
        
    def _escape(self, text: str) -> str:
        if not text: return ""
        return str(text).replace("'", "\\'").replace('"', '\\"')

    def generate(self, report: dict):
        """Build a Cypher load script from the report dictionary."""
        dns = report.get('dns_intelligence', {})
        s = report.get('summary', {})
        
        domain = dns.get('domain', 'unknown')
        cypher = []
        
        # 1. ROOT DOMAIN
        cypher.append(f"MERGE (d:Domain {{name: '{self._escape(domain)}'}})")
        cypher.append(f"SET d.in_scope = true")
        
        # 2. SUBDOMAINS
        for sub in dns.get('subdomains', []):
            cypher.append(f"MERGE (sd:Domain {{name: '{self._escape(sub)}'}})")
            cypher.append(f"MERGE (sd)-[:SUBDOMAIN_OF]->(d)")
            
        # 3. IP ADDRESSES
        for ip in dns.get('ip_addresses', []):
            cypher.append(f"MERGE (ip:IPAddress {{ip: '{self._escape(ip)}'}})")
            cypher.append(f"MERGE (d)-[:RESOLVES_TO]->(ip)")
            
        # 4. TECH STACK
        for tech in s.get('tech_stack', []):
            cypher.append(f"MERGE (t:Technology {{name: '{self._escape(tech)}'}})")
            cypher.append(f"MERGE (d)-[:USES_TECH]->(t)")
            
        # 5. SERVER / PROVIDER
        provider = dns.get('cdn_hosting', [''])[0] if dns.get('cdn_hosting') else "unknown"
        if provider != 'unknown':
            cypher.append(f"MERGE (p:Provider {{name: '{self._escape(provider)}'}})")
            cypher.append(f"MERGE (d)-[:HOSTED_BY]->(p)")
            
        # 6. PEOPLE & CONTACTS
        for person in report.get('people', []):
            name = self._escape(person.get('name', ''))
            role = self._escape(person.get('role', ''))
            if not name: continue
            
            cypher.append(f"MERGE (p:Person {{name: '{name}'}})")
            if role:
                cypher.append(f"SET p.role = '{role}'")
            cypher.append(f"MERGE (d)-[:EMPLOYS]->(p)")
            
        # 7. EMAILS
        for email in s.get('emails', []):
            cypher.append(f"MERGE (e:Email {{address: '{self._escape(email)}'}})")
            cypher.append(f"MERGE (d)-[:EXPOSES_EMAIL]->(e)")
            
        # 8. PHONES
        for phone in s.get('phones', []):
            p_clean = str(phone).replace("'", "")
            cypher.append(f"MERGE (ph:Phone {{number: '{p_clean}'}})")
            cypher.append(f"MERGE (d)-[:EXPOSES_PHONE]->(ph)")
            
        # 9. CONTACT CARDS (Linking People -> Email -> Phone)
        for card in report.get('contact_cards', []):
            names = card.get('names', [])
            emails = card.get('emails', [])
            phones = card.get('phones', [])
            
            if names:
                for name in names:
                    n_esc = self._escape(name)
                    # Relate to Emails
                    for email in emails:
                        e_esc = self._escape(email)
                        cypher.append(
                            f"MATCH (p:Person {{name: '{n_esc}'}}), (e:Email {{address: '{e_esc}'}}) "
                            f"MERGE (p)-[:OWNS_EMAIL]->(e)"
                        )
                    # Relate to Phones
                    for phone in phones:
                        p_esc = str(phone).replace("'", "")
                        cypher.append(
                            f"MATCH (p:Person {{name: '{n_esc}'}}), (ph:Phone {{number: '{p_esc}'}}) "
                            f"MERGE (p)-[:OWNS_PHONE]->(ph)"
                        )

        # 10. ACTIVE DISCOVERY FILES
        for disc in report.get('active_discovery', []):
            path = self._escape(disc.get('path', ''))
            cypher.append(f"MERGE (f:ExposedFile {{path: '{path}'}})")
            cypher.append(f"MERGE (d)-[:EXPOSES_FILE]->(f)")
            
        try:
            with open(self.cypher_path, 'w', encoding='utf-8') as f:
                f.write("// APEX-COLLECTOR v4.0 (Enterprise) - Threat Graph Cypher Script\n")
                f.write("// Run this in Neo4j Desktop or Browser to instantly map the target infrastructure.\n\n")
                f.write(";\n".join(cypher))
                f.write(";\n")
        except Exception as e:
            print(f"[GraphExporter] Failed to write Cypher: {e}")
