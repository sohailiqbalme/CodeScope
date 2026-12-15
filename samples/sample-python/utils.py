"""Utilities (planted: complex function with CCN > 15)."""  # Maps scores to grades through many branches. Lizard measures the decision count of classify_score.

# Return a grade for a numeric score from main. The decision chain intentionally exceeds the complexity threshold.
def classify_score(score):
    if score >= 97:
        return "A+"
    elif score >= 93:
        return "A"
    elif score >= 90:
        return "A-"
    elif score >= 87:
        return "B+"
    elif score >= 83:
        return "B"
    elif score >= 80:
        return "B-"
    elif score >= 77:
        return "C+"
    elif score >= 73:
        return "C"
    elif score >= 70:
        return "C-"
    elif score >= 67:
        return "D+"
    elif score >= 63:
        return "D"
    elif score >= 60:
        return "D-"
    elif score >= 50:
        return "E"
    elif score >= 40:
        return "F+"
    elif score >= 30:
        return "F"
    elif score >= 20:
        return "G"
    elif score >= 10:
        return "H"
    elif score >= 0:
        return "I"
    else:
        return "invalid"
