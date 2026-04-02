# backend/rules_engine.py
"""
CyberShield — rules_engine.py
Core algorithm that evaluates assessment answers and returns a Risk Profile.
Implements weighted scoring across different regulatory frameworks.
"""

from typing import Dict, List, Any, Optional


class RulesEngine:
    """Evaluates compliance assessment responses and generates risk profiles."""

    # Weight mappings for different answer values
    ANSWER_WEIGHTS = {
        # Positive/Compliant answers
        "2": 100,    # Fully compliant
        "1": 50,     # Partially compliant
        "0": 0,      # Non-compliant
        "-1": None,  # Not applicable - excluded from scoring
    }

    # Framework definitions with their question mappings
    FRAMEWORKS = {
        "GDPR": {
            "questions": [
                "gdpr_lawful_basis",
                "gdpr_consent",
                "gdpr_dsr",
                "gdpr_breach_plan",
                "gdpr_ropa",
                "gdpr_dpo"
            ],
            "weight": 1.0
        },
        "CCPA": {
            "questions": [
                "ccpa_right_to_know",
                "ccpa_privacy_policy",
                "ccpa_opt_out",
                "ccpa_deletion"
            ],
            "weight": 1.0
        },
        "HIPAA": {
            "questions": [
                "hipaa_applicable",
                "hipaa_admin",
                "hipaa_physical",
                "hipaa_technical",
                "hipaa_baa"
            ],
            "weight": 1.0
        },
        "General Security": {
            "questions": [
                "sec_policy",
                "sec_encryption",
                "sec_mfa",
                "sec_training",
                "sec_backup",
                "sec_pentest",
                "sec_access",
                "sec_irt"
            ],
            "weight": 1.0
        }
    }

    # Recommendation templates based on gaps
    RECOMMENDATIONS = {
        "gdpr_lawful_basis": {
            "low": {
                "title": "Document Lawful Bases for Processing",
                "description": "Create and maintain a Record of Processing Activities (RoPA) documenting the legal basis for each data processing activity. GDPR Article 6 requires explicit lawful bases.",
                "priority": "Critical",
                "law": "GDPR"
            },
            "medium": {
                "title": "Complete Lawful Basis Documentation",
                "description": "Expand documentation of processing activities to cover all data processing operations. Ensure each purpose has a clearly identified legal basis.",
                "priority": "Medium",
                "law": "GDPR"
            }
        },
        "gdpr_consent": {
            "low": {
                "title": "Implement Explicit Consent Mechanism",
                "description": "Replace pre-ticked boxes with explicit, granular consent checkboxes. Ensure consent is freely given, specific, informed, and easy to withdraw.",
                "priority": "Critical",
                "law": "GDPR"
            },
            "medium": {
                "title": "Review Consent Collection Practices",
                "description": "Audit current consent mechanisms to ensure they meet GDPR standards. Implement easy opt-out mechanisms.",
                "priority": "Medium",
                "law": "GDPR"
            }
        },
        "gdpr_dsr": {
            "low": {
                "title": "Establish Data Subject Request Process",
                "description": "Create a formal process to handle access, deletion, rectification, and portability requests within 30 days. Designate a point of contact.",
                "priority": "Critical",
                "law": "GDPR"
            },
            "medium": {
                "title": "Formalize Data Subject Request Handling",
                "description": "Document existing DSR handling processes and ensure consistent response times. Train staff on identifying and escalating requests.",
                "priority": "Medium",
                "law": "GDPR"
            }
        },
        "gdpr_breach_plan": {
            "low": {
                "title": "Develop Data Breach Response Plan",
                "description": "Create a comprehensive incident response plan covering detection, containment, assessment, and notification within 72 hours to supervisory authorities.",
                "priority": "Critical",
                "law": "GDPR"
            },
            "medium": {
                "title": "Test Breach Response Procedures",
                "description": "Run tabletop exercises to validate your breach response plan. Ensure team members understand their roles and notification timelines.",
                "priority": "High",
                "law": "GDPR"
            }
        },
        "gdpr_ropa": {
            "low": {
                "title": "Create Record of Processing Activities",
                "description": "Maintain Article 30-compliant records of all processing activities including purposes, data categories, recipients, and retention periods.",
                "priority": "High",
                "law": "GDPR"
            },
            "medium": {
                "title": "Update Processing Records",
                "description": "Review and update existing processing records to ensure completeness. Include data transfers, security measures, and retention schedules.",
                "priority": "Medium",
                "law": "GDPR"
            }
        },
        "gdpr_dpo": {
            "low": {
                "title": "Appoint Data Protection Officer (DPO)",
                "description": "If your organization processes large-scale sensitive data or monitors individuals systematically, designate a qualified DPO and register with authorities.",
                "priority": "High",
                "law": "GDPR"
            }
        },
        "ccpa_right_to_know": {
            "low": {
                "title": "Implement Consumer Access Portal",
                "description": "Provide an online portal and toll-free number for California consumers to request information about collected personal data.",
                "priority": "Critical",
                "law": "CCPA"
            },
            "medium": {
                "title": "Establish Access Request Process",
                "description": "Create a documented process for handling right-to-know requests with 45-day response requirements.",
                "priority": "Medium",
                "law": "CCPA"
            }
        },
        "ccpa_privacy_policy": {
            "low": {
                "title": "Update Privacy Policy for CCPA",
                "description": "Ensure privacy policy includes categories of personal information collected, sources, business purposes, and third-party sharing disclosures.",
                "priority": "Critical",
                "law": "CCPA"
            },
            "medium": {
                "title": "Refresh Privacy Policy Disclosures",
                "description": "Update privacy policy to reflect current data practices and include all required CCPA disclosures within last 12 months.",
                "priority": "Medium",
                "law": "CCPA"
            }
        },
        "ccpa_opt_out": {
            "low": {
                "title": "Add 'Do Not Sell' Opt-Out Mechanism",
                "description": "Place a clear 'Do Not Sell or Share My Personal Information' link on your homepage and honor opt-out requests globally.",
                "priority": "Critical",
                "law": "CCPA"
            }
        },
        "ccpa_deletion": {
            "low": {
                "title": "Implement Data Deletion Process",
                "description": "Establish process to honor consumer deletion requests within 45 days, including notifying service providers.",
                "priority": "High",
                "law": "CCPA"
            }
        },
        "hipaa_admin": {
            "low": {
                "title": "Implement Administrative Safeguards",
                "description": "Establish security management process, workforce training, information access management, and security officer designation.",
                "priority": "Critical",
                "law": "HIPAA"
            },
            "medium": {
                "title": "Strengthen Administrative Controls",
                "description": "Review and document security policies. Implement regular workforce training on PHI handling and security incidents.",
                "priority": "High",
                "law": "HIPAA"
            }
        },
        "hipaa_physical": {
            "low": {
                "title": "Implement Physical Safeguards",
                "description": "Secure facilities with access controls, implement workstation security policies, and ensure device encryption for mobile devices.",
                "priority": "Critical",
                "law": "HIPAA"
            },
            "medium": {
                "title": "Enhance Physical Security Controls",
                "description": "Review facility access logs, implement clean desk policy, and ensure proper disposal of PHI-containing materials.",
                "priority": "Medium",
                "law": "HIPAA"
            }
        },
        "hipaa_technical": {
            "low": {
                "title": "Implement Technical Safeguards",
                "description": "Deploy access controls, unique user IDs, audit logs, encryption for data at rest and in transit, and automatic logoff.",
                "priority": "Critical",
                "law": "HIPAA"
            },
            "medium": {
                "title": "Strengthen Technical Controls",
                "description": "Review encryption practices, implement MFA, enable comprehensive audit logging, and ensure integrity controls.",
                "priority": "High",
                "law": "HIPAA"
            }
        },
        "hipaa_baa": {
            "low": {
                "title": "Execute Business Associate Agreements",
                "description": "Sign BAAs with all vendors who access, store, or process PHI. Ensure BAAs include required HIPAA security and breach notification provisions.",
                "priority": "Critical",
                "law": "HIPAA"
            },
            "medium": {
                "title": "Review Business Associate Agreements",
                "description": "Audit existing vendor contracts to ensure BAAs are in place with all PHI-handling vendors and contain required provisions.",
                "priority": "High",
                "law": "HIPAA"
            }
        },
        "sec_policy": {
            "low": {
                "title": "Adopt Information Security Policy",
                "description": "Create a comprehensive, documented security policy covering access control, incident response, data classification, and acceptable use.",
                "priority": "Critical",
                "law": "General Security"
            }
        },
        "sec_encryption": {
            "low": {
                "title": "Implement Data Encryption",
                "description": "Deploy TLS 1.2+ for data in transit and AES-256 encryption for data at rest across all systems storing sensitive data.",
                "priority": "Critical",
                "law": "General Security"
            },
            "medium": {
                "title": "Complete Encryption Implementation",
                "description": "Extend encryption coverage to remaining systems. Ensure proper key management practices.",
                "priority": "High",
                "law": "General Security"
            }
        },
        "sec_mfa": {
            "low": {
                "title": "Enforce Multi-Factor Authentication",
                "description": "Require MFA for all systems accessing personal data, including email, cloud apps, and VPN access.",
                "priority": "Critical",
                "law": "General Security"
            }
        },
        "sec_training": {
            "low": {
                "title": "Implement Security Awareness Training",
                "description": "Conduct annual security training for all employees including phishing simulations and policy acknowledgment.",
                "priority": "High",
                "law": "General Security"
            }
        },
        "sec_backup": {
            "low": {
                "title": "Establish Backup and Recovery Procedures",
                "description": "Implement automated daily backups with regular testing of restoration procedures. Store backups securely offline.",
                "priority": "High",
                "law": "General Security"
            }
        },
        "sec_pentest": {
            "low": {
                "title": "Conduct Security Assessments",
                "description": "Schedule annual third-party penetration testing and quarterly internal vulnerability scans.",
                "priority": "High",
                "law": "General Security"
            }
        },
        "sec_access": {
            "low": {
                "title": "Implement Least-Privilege Access Controls",
                "description": "Establish role-based access control with quarterly access reviews. Remove unnecessary permissions promptly.",
                "priority": "High",
                "law": "General Security"
            }
        },
        "sec_irt": {
            "low": {
                "title": "Create Incident Response Plan",
                "description": "Develop documented IRP with clear roles, communication channels, and testing schedule. Include breach notification procedures.",
                "priority": "Critical",
                "law": "General Security"
            },
            "medium": {
                "title": "Test Incident Response Plan",
                "description": "Conduct tabletop exercises to validate IRP effectiveness. Update plan based on lessons learned.",
                "priority": "High",
                "law": "General Security"
            }
        }
    }

    @classmethod
    def evaluate(cls, answers: Dict[str, Any], payload: Dict[str, Any]) -> Dict[str, Any]:
        """
        Evaluate assessment answers and return risk profile.

        Args:
            answers: Dictionary of question field names to numeric values
            payload: Full assessment payload with business info

        Returns:
            Dictionary containing score, risk_level, law_scores, recommendations, etc.
        """
        law_scores = {}
        law_covered = []
        all_scores = []
        recommendations = []

        # Calculate score per framework
        for law_name, framework in cls.FRAMEWORKS.items():
            law_score, law_recommendations, law_compliant = cls._evaluate_framework(
                answers, framework, law_name
            )

            if law_compliant > 0:  # Only include frameworks that were actually assessed
                law_scores[law_name] = law_score
                law_covered.append(law_name)
                all_scores.append(law_score)
                recommendations.extend(law_recommendations)

        # Calculate overall score (average of all assessed frameworks)
        if all_scores:
            overall_score = sum(all_scores) // len(all_scores)
        else:
            overall_score = 0

        # Determine risk level
        if overall_score >= 80:
            risk_level = "Low Risk"
        elif overall_score >= 60:
            risk_level = "Moderate Risk"
        elif overall_score >= 40:
            risk_level = "Elevated Risk"
        else:
            risk_level = "High Risk"

        # Count issues by severity
        critical_count = sum(1 for r in recommendations if r.get("priority") == "Critical")
        moderate_count = sum(1 for r in recommendations if r.get("priority") in ["High", "Medium"])
        compliant_count = len([q for q in answers.values() if q == 2])

        return {
            "score": overall_score,
            "risk_level": risk_level,
            "law_scores": law_scores,
            "laws_covered": law_covered,
            "recommendations": recommendations,
            "critical": critical_count,
            "moderate": moderate_count,
            "compliant": compliant_count
        }

    @classmethod
    def _evaluate_framework(cls, answers: Dict[str, Any], framework: Dict[str, Any],
                            law_name: str) -> tuple:
        """
        Evaluate a single regulatory framework.

        Returns:
            Tuple of (score_percentage, recommendations_list, questions_assessed_count)
        """
        scores = []
        recommendations = []
        questions_assessed = 0

        for question_key in framework["questions"]:
            answer = answers.get(question_key)

            if answer is None:
                continue

            # Skip "Not Applicable" answers (-1)
            if answer == -1 or answer == "-1":
                continue

            # Convert to float/int if needed
            try:
                score_value = float(answer)
            except (ValueError, TypeError):
                continue

            # Map answer to percentage
            if score_value == 2:
                weighted_score = 100
            elif score_value == 1:
                weighted_score = 50
            elif score_value == 0:
                weighted_score = 0
            else:
                continue

            scores.append(weighted_score)
            questions_assessed += 1

            # Add recommendation for non-compliant or partially compliant answers
            if weighted_score < 100 and question_key in cls.RECOMMENDATIONS:
                if weighted_score == 0:
                    # Critical gap
                    rec = cls.RECOMMENDATIONS[question_key].get("low")
                else:
                    # Partial compliance
                    rec = cls.RECOMMENDATIONS[question_key].get("medium", 
                           cls.RECOMMENDATIONS[question_key].get("low"))

                if rec and rec not in recommendations:
                    recommendations.append(rec.copy())

        # Calculate percentage score
        if scores:
            avg_score = sum(scores) / len(scores)
            law_score = int(avg_score)
        else:
            law_score = 0

        return law_score, recommendations, questions_assessed

    @classmethod
    def get_critical_actions(cls, recommendations: List[Dict]) -> List[Dict]:
        """Extract only critical priority recommendations."""
        return [r for r in recommendations if r.get("priority") == "Critical"]

    @classmethod
    def get_high_priority_actions(cls, recommendations: List[Dict]) -> List[Dict]:
        """Extract high and medium priority recommendations."""
        return [r for r in recommendations if r.get("priority") in ["High", "Medium"]]