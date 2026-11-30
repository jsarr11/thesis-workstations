-- 006: Ο κανόνας A.8.6 Capacity management του Compliance Engine στο Policy Checklist κάθε profile (προεπιλογή ON).
-- Το engine συμπληρώνει requests και limits CPU/μνήμης σε κάθε container (αυτόματη διόρθωση) και μπλοκάρει
-- requests μεγαλύτερα από τα limits. Οι τιμές κάθε profile είναι στη στήλη custom_value (φαίνεται στο checklist)
-- και στέλνονται στο engine ως παράμετροι του κανόνα.

INSERT INTO policy_rules (profile_id, rule_key, description, iso_control, custom_value, is_enabled)
SELECT p.id,
       'A.8.6',
       'Capacity management: κάθε container με requests και limits CPU/μνήμης (τιμές του profile), requests ≤ limits',
       'ISO 27001 A.8.6 · Kubernetes resource limits',
       CASE p.name
         WHEN 'data-analyst' THEN 'requests.cpu=500m, requests.memory=1Gi, limits.cpu=2, limits.memory=4Gi'
         WHEN 'devops'       THEN 'requests.cpu=250m, requests.memory=512Mi, limits.cpu=1, limits.memory=2Gi'
         ELSE                     'requests.cpu=250m, requests.memory=512Mi, limits.cpu=1, limits.memory=1Gi'
       END,
       TRUE
  FROM profiles p
ON CONFLICT (profile_id, rule_key) DO NOTHING;
