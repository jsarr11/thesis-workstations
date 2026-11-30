-- 008: Ο κανόνας A.8.12 Data leakage prevention του Compliance Engine στο Policy Checklist κάθε profile
-- (προεπιλογή ON). Το engine κάνει το root filesystem κάθε container μόνο για ανάγνωση και προσθέτει έναν εγγράψιμο
-- φάκελο (emptyDir) για κάθε path της στήλης custom_value· μπλοκάρει secrets που περνούν ως μεταβλητές περιβάλλοντος.
-- Το VS Code των workstations γράφει μόνο στο HOME (/home/workspace)· το /tmp χρειάζεται για προσωρινά αρχεία των εργαλείων.

INSERT INTO policy_rules (profile_id, rule_key, description, iso_control, custom_value, is_enabled)
SELECT p.id,
       'A.8.12',
       'Data leakage prevention: root filesystem μόνο για ανάγνωση (εγγράψιμοι φάκελοι στην τιμή) και όχι secrets σε μεταβλητές',
       'ISO 27001 A.8.12 · CIS K8s v1.8 5.4.1 · NSA/CISA read-only root FS',
       'writable=/home/workspace, /tmp',
       TRUE
  FROM profiles p
ON CONFLICT (profile_id, rule_key) DO NOTHING;
