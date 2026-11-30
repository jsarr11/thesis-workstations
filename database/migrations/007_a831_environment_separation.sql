-- 007: Ο κανόνας A.8.31 Separation of development, test and production environments του Compliance Engine στο
-- Policy Checklist κάθε profile (προεπιλογή ON). Το engine βάζει το namespace του profile στο manifest, αν λείπει, και το
-- label environment στο Pod, και μπλοκάρει το default, τα namespaces του συστήματος και κάθε άλλο ρητό namespace.
-- Οι τιμές είναι στη στήλη custom_value (φαίνεται στο checklist) και στέλνονται στο engine ως παράμετροι του κανόνα.
-- Το namespace πρέπει να είναι ίδιο με το K8S_NAMESPACE του Manager· αλλιώς το Kubernetes απορρίπτει το Pod.

INSERT INTO policy_rules (profile_id, rule_key, description, iso_control, custom_value, is_enabled)
SELECT p.id,
       'A.8.31',
       'Separation of environments: κάθε workstation στο δικό του namespace (ποτέ default) και με label environment',
       'ISO 27001 A.8.31 · CIS K8s v1.8 5.7.1, 5.7.4',
       'namespace=workstations, environment=development',
       TRUE
  FROM profiles p
ON CONFLICT (profile_id, rule_key) DO NOTHING;
