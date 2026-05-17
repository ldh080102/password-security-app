import streamlit as st
import secrets
import string
import re


# -----------------------------
# 1. 흔한 비밀번호 목록
# -----------------------------
COMMON_PASSWORDS = {
    "1234", "12345", "123456", "12345678", "0000", "1111",
    "password", "qwerty", "admin", "iloveyou", "abc123",
    "password123", "qwer1234", "asdf1234", "letmein",
    "welcome", "monkey", "dragon", "football", "baseball"
}


# -----------------------------
# 2. 문자 종류 검사 함수
# -----------------------------
def check_character_types(password):
    """
    비밀번호에 소문자, 대문자, 숫자, 특수문자가 포함되어 있는지 검사한다.
    """
    has_lower = any(ch in string.ascii_lowercase for ch in password)
    has_upper = any(ch in string.ascii_uppercase for ch in password)
    has_digit = any(ch in string.digits for ch in password)
    has_special = any(ch in string.punctuation for ch in password)

    count = sum([has_lower, has_upper, has_digit, has_special])

    return {
        "lower": has_lower,
        "upper": has_upper,
        "digit": has_digit,
        "special": has_special,
        "count": count
    }


# -----------------------------
# 3. 반복 패턴 검사 함수
# -----------------------------
def has_repeated_pattern(password):
    """
    aaa, 111, !!!처럼 같은 문자가 3번 이상 반복되는 경우,
    또는 abcabc, 1212처럼 문자열이 반복되는 경우를 검사한다.
    """
    if re.search(r"(.)\1\1", password):
        return True

    if len(password) >= 4 and len(password) % 2 == 0:
        half = len(password) // 2
        if password[:half] == password[half:]:
            return True

    return False


# -----------------------------
# 4. 연속 패턴 검사 함수
# -----------------------------
def has_sequential_pattern(password):
    """
    123, 234, abc, bcd, qwe 같은 연속 숫자·문자·키보드 배열 패턴을 검사한다.
    """
    sequences = [
        "0123456789",
        "9876543210",
        "abcdefghijklmnopqrstuvwxyz",
        "zyxwvutsrqponmlkjihgfedcba",
        "qwertyuiop",
        "poiuytrewq",
        "asdfghjkl",
        "lkjhgfdsa"
    ]

    lower_pw = password.lower()

    for seq in sequences:
        for i in range(len(seq) - 2):
            if seq[i:i + 3] in lower_pw:
                return True

    return False


# -----------------------------
# 5. 개인정보형 패턴 검사 함수
# -----------------------------
def looks_like_personal_info(password):
    """
    생년월일, 전화번호처럼 보이는 숫자 패턴을 단순 검사한다.
    완벽한 개인정보 탐지는 아니지만, 수행평가용 진단 기준으로 활용한다.
    """
    only_digits = password.isdigit()

    # 6자리 또는 8자리 숫자는 생년월일 형태일 가능성이 있다.
    if only_digits and len(password) in [6, 8]:
        return True

    # 010이 포함되고 숫자가 8자리 이상이면 전화번호형 패턴일 가능성이 있다.
    digits_only = re.sub(r"\D", "", password)
    if "010" in password and len(digits_only) >= 8:
        return True

    return False


# -----------------------------
# 6. 이론적 조합 수 계산 함수
# -----------------------------
def estimate_search_space(password):
    """
    사용된 문자 종류를 바탕으로 가능한 조합 수를 대략 계산한다.
    계산식: 문자 집합 크기 ^ 비밀번호 길이
    """
    char_set_size = 0

    if any(ch in string.ascii_lowercase for ch in password):
        char_set_size += 26
    if any(ch in string.ascii_uppercase for ch in password):
        char_set_size += 26
    if any(ch in string.digits for ch in password):
        char_set_size += 10
    if any(ch in string.punctuation for ch in password):
        char_set_size += len(string.punctuation)

    if char_set_size == 0:
        return 0

    return char_set_size ** len(password)


# -----------------------------
# 7. 비밀번호 안전성 분석 함수
# -----------------------------
def analyze_password(password):
    """
    비밀번호를 분석하여 점수, 등급, 취약 원인, 개선 대안을 반환한다.
    기본 점수 100점에서 취약 요소가 발견될 때마다 감점하는 방식이다.
    """
    score = 100
    problems = []
    suggestions = []

    length = len(password)
    char_types = check_character_types(password)

    if length == 0:
        return {
            "score": 0,
            "level": "입력 없음",
            "problems": ["비밀번호가 입력되지 않았습니다."],
            "suggestions": ["비밀번호를 입력한 뒤 다시 진단하세요."],
            "search_space": 0,
            "char_types": char_types
        }

    # 길이 검사
    if length < 8:
        score -= 35
        problems.append("비밀번호 길이가 8자 미만으로 너무 짧습니다.")
        suggestions.append("최소 12자 이상으로 늘리는 것이 좋습니다.")
    elif length < 12:
        score -= 15
        problems.append("비밀번호 길이가 다소 짧습니다.")
        suggestions.append("12자 이상으로 늘리면 대입 공격에 더 강해집니다.")
    elif length >= 16:
        score += 5

    # 문자 종류 검사
    if char_types["count"] == 1:
        score -= 25
        problems.append("한 종류의 문자만 사용되었습니다.")
        suggestions.append("영문 대소문자, 숫자, 특수문자를 함께 사용하는 것이 좋습니다.")
    elif char_types["count"] == 2:
        score -= 10
        problems.append("문자 조합의 다양성이 부족합니다.")
        suggestions.append("서로 다른 문자 종류를 더 추가하세요.")

    # 흔한 비밀번호 검사
    if password.lower() in COMMON_PASSWORDS:
        score -= 40
        problems.append("흔히 사용되는 비밀번호 목록에 포함되어 있습니다.")
        suggestions.append("1234, password, qwerty 같은 흔한 비밀번호는 피해야 합니다.")

    # 반복 패턴 검사
    if has_repeated_pattern(password):
        score -= 20
        problems.append("반복 문자 또는 반복 문자열 패턴이 포함되어 있습니다.")
        suggestions.append("aaaa, 1111, abcabc 같은 반복 패턴을 피하세요.")

    # 연속 패턴 검사
    if has_sequential_pattern(password):
        score -= 20
        problems.append("연속된 숫자, 알파벳, 키보드 배열 패턴이 포함되어 있습니다.")
        suggestions.append("1234, abcd, qwerty 같은 연속 패턴을 피하세요.")

    # 개인정보형 패턴 검사
    if looks_like_personal_info(password):
        score -= 20
        problems.append("생년월일 또는 전화번호 같은 개인정보형 패턴일 가능성이 있습니다.")
        suggestions.append("생년월일, 전화번호, 학번처럼 추측 가능한 정보는 사용하지 않는 것이 좋습니다.")

    # 점수 범위 제한
    score = max(0, min(score, 100))

    # 점수에 따른 등급 분류
    if score < 30:
        level = "매우 취약"
    elif score < 50:
        level = "취약"
    elif score < 70:
        level = "보통"
    elif score < 85:
        level = "안전"
    else:
        level = "매우 안전"

    if not problems:
        problems.append("뚜렷한 취약 패턴은 발견되지 않았습니다.")

    if not suggestions:
        suggestions.append("현재 비밀번호는 비교적 안전하지만, 서비스마다 서로 다른 비밀번호를 사용하는 것이 좋습니다.")

    return {
        "score": score,
        "level": level,
        "problems": problems,
        "suggestions": suggestions,
        "search_space": estimate_search_space(password),
        "char_types": char_types
    }


# -----------------------------
# 8. 안전한 랜덤 비밀번호 생성 함수
# -----------------------------
def generate_strong_password(length=16):
    """
    대문자, 소문자, 숫자, 특수문자를 포함하는 안전한 예시 비밀번호를 생성한다.
    """
    if length < 12:
        length = 12

    lower = secrets.choice(string.ascii_lowercase)
    upper = secrets.choice(string.ascii_uppercase)
    digit = secrets.choice(string.digits)
    special = secrets.choice(string.punctuation)

    all_characters = string.ascii_letters + string.digits + string.punctuation

    remaining = [
        secrets.choice(all_characters)
        for _ in range(length - 4)
    ]

    password_list = [lower, upper, digit, special] + remaining

    # 순서를 섞어서 문자 종류가 특정 위치에 고정되지 않게 한다.
    secrets.SystemRandom().shuffle(password_list)

    return "".join(password_list)


# -----------------------------
# 9. 패스프레이즈 생성 함수
# -----------------------------
def generate_passphrase():
    """
    기억하기 쉬운 단어 조합형 비밀번호 예시를 생성한다.
    """
    words = [
        "Physics", "Robot", "Security", "Signal", "Circuit",
        "Future", "School", "Energy", "Data", "System",
        "Ocean", "River", "Mountain", "Blue", "Green",
        "Light", "Power", "Code", "Logic", "Digital"
    ]

    selected_words = [
        secrets.choice(words),
        secrets.choice(words),
        secrets.choice(words)
    ]

    year = str(secrets.choice(range(2026, 2031)))
    special = secrets.choice(["!", "@", "#", "$", "%"])

    passphrase = "-".join(selected_words) + "-" + year + special

    return passphrase


# -----------------------------
# 10. 등급에 따른 안내 메시지
# -----------------------------
def show_level_message(level):
    if level == "매우 취약":
        st.error("이 비밀번호는 매우 취약합니다. 즉시 변경하는 것이 좋습니다.")
    elif level == "취약":
        st.warning("이 비밀번호는 취약합니다. 길이와 문자 조합을 개선하는 것이 좋습니다.")
    elif level == "보통":
        st.info("이 비밀번호는 보통 수준입니다. 더 긴 비밀번호나 패스프레이즈로 개선할 수 있습니다.")
    elif level == "안전":
        st.success("이 비밀번호는 비교적 안전한 편입니다.")
    elif level == "매우 안전":
        st.success("이 비밀번호는 매우 안전한 편입니다. 단, 서비스별로 서로 다른 비밀번호를 사용하는 것이 좋습니다.")


# -----------------------------
# 11. Streamlit 화면 구성
# -----------------------------
st.set_page_config(
    page_title="비밀번호 안전성 진단 프로그램",
    page_icon="🔐",
    layout="wide"
)

st.title("🔐 비밀번호 안전성 진단 및 개선 대안 추천 프로그램")

st.write(
    """
    이 프로그램은 사용자가 입력한 비밀번호의 길이, 문자 조합, 반복 패턴, 연속 패턴,
    흔한 비밀번호 여부를 분석하여 안전성을 진단하고, 취약한 경우 개선 대안을 제시합니다.
    """
)

st.info(
    "주의: 실제로 사용하는 중요한 비밀번호는 입력하지 마세요. "
    "이 프로그램은 수행평가 시연 및 보안 원리 학습을 위한 교육용 프로그램입니다."
)

password = st.text_input("진단할 비밀번호를 입력하세요.", type="password")


# -----------------------------
# 12. 비밀번호 진단 실행
# -----------------------------
if st.button("비밀번호 진단하기"):
    analysis = analyze_password(password)

    st.header("1. 비밀번호 안전성 진단 결과")

    show_level_message(analysis["level"])

    col1, col2, col3 = st.columns(3)

    with col1:
        st.metric("안전 등급", analysis["level"])

    with col2:
        st.metric("보안 점수", f"{analysis['score']} / 100")

    with col3:
        st.metric("비밀번호 길이", f"{len(password)}자")

    st.metric("이론적 조합 수", f"{analysis['search_space']:,}")

    st.subheader("문자 구성 분석")

    char_types = analysis["char_types"]

    type_result = {
        "소문자 포함": "O" if char_types["lower"] else "X",
        "대문자 포함": "O" if char_types["upper"] else "X",
        "숫자 포함": "O" if char_types["digit"] else "X",
        "특수문자 포함": "O" if char_types["special"] else "X",
        "사용된 문자 종류 수": f"{char_types['count']} / 4"
    }

    st.table(type_result)

    st.subheader("취약 원인")
    for problem in analysis["problems"]:
        st.write(f"- {problem}")

    st.subheader("개선 대안")
    for suggestion in analysis["suggestions"]:
        st.write(f"- {suggestion}")

    # -----------------------------
    # 13. 안전한 랜덤 비밀번호 예시
    # -----------------------------
    st.header("2. 안전한 예시 비밀번호 추천")

    st.write(
        """
        아래 예시는 길이와 문자 조합을 충분히 확보한 랜덤 비밀번호입니다.
        대문자, 소문자, 숫자, 특수문자가 최소 한 번 이상 포함되도록 생성했습니다.
        """
    )

    random_password = generate_strong_password(16)
    st.code(random_password)

    st.caption(
        "실제 사용 시에는 서비스마다 서로 다른 비밀번호를 사용하고, 가능하면 비밀번호 관리자와 2단계 인증을 함께 사용하는 것이 좋습니다."
    )

    # -----------------------------
    # 14. 패스프레이즈 추천
    # -----------------------------
    st.header("3. 기억하기 쉬운 패스프레이즈 추천")

    st.write(
        """
        랜덤 비밀번호는 강력하지만 기억하기 어려울 수 있습니다.
        그래서 여러 단어를 조합한 문장형 비밀번호, 즉 패스프레이즈를 사용할 수도 있습니다.
        패스프레이즈는 길이를 확보하면서도 사용자가 기억하기 쉽다는 장점이 있습니다.
        """
    )

    passphrase = generate_passphrase()
    st.code(passphrase)

    st.write(
        """
        예를 들어 `Physics-Robot-Security-2026!`처럼 서로 다른 단어와 숫자,
        특수문자를 조합하면 짧고 단순한 비밀번호보다 추측하기 어려운 구조를 만들 수 있습니다.
        """
    )


# -----------------------------
# 15. 프로그램 제작 의도
# -----------------------------
st.header("4. 프로그램 제작 의도")

st.write(
    """
    이 프로그램은 수업량 유연화 활동에서 탐구한 비밀번호 보안 개념을 바탕으로 제작되었습니다.
    기존 활동에서는 해시, 솔트, KDF를 중심으로 비밀번호가 서버에 어떻게 저장되어야 안전한지 살펴보았다면,
    본 프로그램에서는 사용자가 직접 입력한 비밀번호의 취약성을 분석하고 개선 방향을 제시하는 데 초점을 두었습니다.
    """
)

st.write(
    """
    단순히 비밀번호를 '강함' 또는 '약함'으로만 판단하지 않고,
    길이, 문자 조합, 반복 패턴, 연속 패턴, 흔한 비밀번호 여부 등을 분석하여
    왜 취약한지와 어떻게 개선할 수 있는지를 함께 제시하도록 설계했습니다.
    또한 안전한 랜덤 비밀번호와 패스프레이즈 예시를 제공하여
    보안성과 사용 편의성을 함께 고려하고자 했습니다.
    """
)

st.warning(
    """
    본 프로그램은 교육용 진단 프로그램이므로 실제 보안 시스템을 완전히 대체할 수는 없습니다.
    실제 계정 보호를 위해서는 서비스별 비밀번호 분리, 비밀번호 관리자 사용, 2단계 인증 설정이 함께 필요합니다.
    """
)