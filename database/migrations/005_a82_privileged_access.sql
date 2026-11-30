-- 005: Ο κανόνας A.8.2 Privileged access rights του Compliance Engine στο Policy Checklist κάθε profile (προεπιλογή ON).
-- Το engine προσθέτει capabilities.drop: ["ALL"] σε κάθε container (αυτόματη διόρθωση) και μπλοκάρει privileged: true
-- και κάθε capabilities.add (εκτός από NET_BIND_SERVICE). Τα images τρέχουν ως USER 1000 και δεν χρειάζονται capabilities.

INSERT INTO policy_rules (profile_id, rule_key, description, iso_control, is_enabled)
SELECT p.id,
       'A.8.2',
       'Privileged access rights: τα containers χωρίς Linux capabilities (drop ALL), χωρίς privileged: true και χωρίς capabilities.add',
       'ISO 27001 A.8.2 · CIS K8s v1.8 5.2.2, 5.2.8–5.2.10',
       TRUE
  FROM profiles p
ON CONFLICT (profile_id, rule_key) DO NOTHING;
