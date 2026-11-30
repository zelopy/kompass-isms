"""읽기 전용 가드의 공용 부품 (CLAUDE.md 원칙 2, ADR-004, ADR-057).

공급자마다 가드 구현은 다르지만, 막았을 때 내는 예외는 이 클래스 하나다. 클래스가 둘이 되면
`except ReadOnlyViolation`이 다른 공급자의 위반을 놓치고, 더 넓은 `except Exception`이 받아
가드 위반을 감춘 채 실행이 계속될 수 있다.
"""


class ReadOnlyViolation(Exception):
    """허용 목록에 없는 클라우드 오퍼레이션 호출.

    클라우드 SDK의 오류 클래스를 상속하지 않는다. collector가 수집 실패를 잡아 ERROR로 기록할 때
    가드 위반까지 함께 삼키지 않도록 하기 위해서다.
    """

    def __init__(self, service: str, operation: str) -> None:
        self.service = service
        self.operation = operation
        super().__init__(f"읽기 전용 가드가 {service}:{operation} 호출을 차단했습니다")
