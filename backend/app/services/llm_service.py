"""
Sentinel AI - LLM Service

Purpose:
--------
Provides human-readable security explanations using
the locally running Ollama LLM.

Important architecture principle:
----------------------------------
The LLM does NOT determine:

    - whether traffic is malicious
    - threat score
    - severity
    - attack classification
    - recommended action

Those decisions are already produced by the
deterministic security pipeline.

The LLM only explains the already-computed result.

Production behavior:
--------------------
If Ollama is unavailable or times out, Sentinel
must NOT fail.

Instead, this service returns a deterministic
fallback explanation.
"""

# ============================================================
# IMPORTS
# ============================================================

import os

import requests

from dotenv import load_dotenv

from app.utils.logger import logger


# ============================================================
# LOAD ENVIRONMENT VARIABLES
# ============================================================

load_dotenv()


# ============================================================
# LLM SERVICE
# ============================================================

class LLMService:
    """
    Service responsible for generating security explanations.

    Current provider:
        Ollama

    Current model:
        phi4-mini

    The service is intentionally isolated from the
    LangGraph nodes so the LLM provider can later be
    replaced without changing the security workflow.
    """

    # ========================================================
    # INITIALIZATION
    # ========================================================

    def __init__(self):

        # ----------------------------------------------------
        # Ollama base URL
        # ----------------------------------------------------

        self.base_url = os.getenv(
            "OLLAMA_BASE_URL",
            "http://localhost:11434"
        ).rstrip("/")


        # ----------------------------------------------------
        # Ollama model
        # ----------------------------------------------------

        self.model = os.getenv(
            "OLLAMA_MODEL",
            "phi4-mini"
        )


        # ----------------------------------------------------
        # Generation endpoint
        # ----------------------------------------------------

        self.url = (
            f"{self.base_url}/api/generate"
        )


        # ----------------------------------------------------
        # Health endpoint
        # ----------------------------------------------------

        self.health_url = (
            f"{self.base_url}/api/tags"
        )


        # ----------------------------------------------------
        # Timeout configuration
        #
        # We separate connection timeout from read timeout.
        #
        # Connection timeout:
        # How long we wait to connect to Ollama.
        #
        # Read timeout:
        # How long we wait for Ollama to return data.
        # ----------------------------------------------------

        self.connect_timeout = float(
            os.getenv(
                "OLLAMA_CONNECT_TIMEOUT",
                "5"
            )
        )

        self.read_timeout = float(
            os.getenv(
                "OLLAMA_READ_TIMEOUT",
                "120"
            )
        )


    # ========================================================
    # OLLAMA HEALTH CHECK
    # ========================================================

    def is_available(self) -> bool:
        """
        Check whether Ollama is reachable.

        Returns:
            True  -> Ollama is available
            False -> Ollama is unavailable
        """

        try:

            logger.info(
                "LLM SERVICE | Checking Ollama availability"
            )


            response = requests.get(
                self.health_url,
                timeout=(
                    self.connect_timeout,
                    5,
                ),
            )


            response.raise_for_status()


            logger.info(
                "LLM SERVICE | Ollama is available"
            )


            return True


        except Exception as exc:

            logger.warning(
                "LLM SERVICE | Ollama unavailable | "
                f"error={exc}"
            )


            return False


    # ========================================================
    # GENERATE SECURITY EXPLANATION
    # ========================================================

    def generate_security_explanation(
        self,
        ip: str,
        score: int,
        severity: str,
        attack: str,
        confidence: float,
        malicious_ip: bool,
        abuse_score: int,
        country: str,
        isp: str,
        intelligence_source: str,
        recommendation: str,
    ) -> str:
        """
        Generate a concise SOC explanation.

        If Ollama fails, a deterministic fallback
        explanation is returned.

        This guarantees that the security workflow
        can continue even when the LLM is unavailable.
        """

        # ====================================================
        # LOG REQUEST
        # ====================================================

        logger.info(
            "LLM SERVICE | "
            f"Generating security explanation | "
            f"model={self.model} | "
            f"severity={severity}"
        )


        # ====================================================
        # HEALTH CHECK
        # ====================================================

        if not self.is_available():

            logger.warning(
                "LLM SERVICE | "
                "Ollama unavailable | "
                "Using fallback explanation"
            )

            return self._fallback_explanation(
                ip=ip,
                score=score,
                severity=severity,
                attack=attack,
                confidence=confidence,
                malicious_ip=malicious_ip,
                abuse_score=abuse_score,
                recommendation=recommendation,
            )


        # ====================================================
        # BUILD PROMPT
        # ====================================================

        prompt = f"""
You are a cybersecurity SOC assistant.

Security incident:

IP: {ip}
Threat score: {score}
Severity: {severity}
Attack: {attack}
Confidence: {confidence}
Malicious IP: {malicious_ip}
Abuse score: {abuse_score}
Country: {country}
ISP: {isp}
Intelligence source: {intelligence_source}
Recommended action: {recommendation}

Write a concise SOC explanation.

Rules:

1. Explain why the severity is {severity}.
2. Mention the strongest evidence.
3. Explain the recommended action.
4. Do not change the severity.
5. Do not invent facts.
6. Do not recommend a different action.
7. Maximum 80 words.
"""


        # ====================================================
        # OLLAMA REQUEST
        # ====================================================

        payload = {

            "model": self.model,

            "prompt": prompt,

            "stream": False,

            # Keep model loaded temporarily.
            "keep_alive": "10m",

            "options": {

                # Low temperature keeps security
                # explanations deterministic.
                "temperature": 0.1,

                # Maximum generated tokens.
                "num_predict": 80,

                # Context window.
                "num_ctx": 2048,
            },
        }


        try:

            logger.info(
                "LLM SERVICE | "
                "Sending generation request to Ollama"
            )


            response = requests.post(
                self.url,
                json=payload,
                timeout=(
                    self.connect_timeout,
                    self.read_timeout,
                ),
            )


            response.raise_for_status()


            result = response.json()


            explanation = result.get(
                "response",
                ""
            ).strip()


            # =================================================
            # EMPTY RESPONSE
            # =================================================

            if not explanation:

                logger.warning(
                    "LLM SERVICE | "
                    "Ollama returned empty response | "
                    "Using fallback"
                )


                return self._fallback_explanation(
                    ip=ip,
                    score=score,
                    severity=severity,
                    attack=attack,
                    confidence=confidence,
                    malicious_ip=malicious_ip,
                    abuse_score=abuse_score,
                    recommendation=recommendation,
                )


            # =================================================
            # SUCCESS
            # =================================================

            logger.info(
                "LLM SERVICE | "
                "Security explanation generated successfully"
            )


            return explanation


        # ====================================================
        # REQUEST TIMEOUT
        # ====================================================

        except requests.exceptions.Timeout as exc:

            logger.error(
                "LLM SERVICE | "
                f"Ollama request timed out | "
                f"error={exc}"
            )


            return self._fallback_explanation(
                ip=ip,
                score=score,
                severity=severity,
                attack=attack,
                confidence=confidence,
                malicious_ip=malicious_ip,
                abuse_score=abuse_score,
                recommendation=recommendation,
            )


        # ====================================================
        # CONNECTION ERROR
        # ====================================================

        except requests.exceptions.ConnectionError as exc:

            logger.error(
                "LLM SERVICE | "
                f"Could not connect to Ollama | "
                f"error={exc}"
            )


            return self._fallback_explanation(
                ip=ip,
                score=score,
                severity=severity,
                attack=attack,
                confidence=confidence,
                malicious_ip=malicious_ip,
                abuse_score=abuse_score,
                recommendation=recommendation,
            )


        # ====================================================
        # HTTP ERROR
        # ====================================================

        except requests.exceptions.HTTPError as exc:

            logger.error(
                "LLM SERVICE | "
                f"Ollama HTTP error | "
                f"error={exc}"
            )


            return self._fallback_explanation(
                ip=ip,
                score=score,
                severity=severity,
                attack=attack,
                confidence=confidence,
                malicious_ip=malicious_ip,
                abuse_score=abuse_score,
                recommendation=recommendation,
            )


        # ====================================================
        # INVALID RESPONSE / OTHER ERROR
        # ====================================================

        except Exception as exc:

            logger.exception(
                "LLM SERVICE | "
                f"Unexpected LLM error | "
                f"error={exc}"
            )


            return self._fallback_explanation(
                ip=ip,
                score=score,
                severity=severity,
                attack=attack,
                confidence=confidence,
                malicious_ip=malicious_ip,
                abuse_score=abuse_score,
                recommendation=recommendation,
            )


    # ========================================================
    # FALLBACK EXPLANATION
    # ========================================================

    @staticmethod
    def _fallback_explanation(
        ip: str,
        score: int,
        severity: str,
        attack: str,
        confidence: float,
        malicious_ip: bool,
        abuse_score: int,
        recommendation: str,
    ) -> str:
        """
        Generate a deterministic explanation when the
        LLM is unavailable.

        This is intentionally NOT an LLM-generated response.

        It is based only on evidence already calculated
        by Sentinel.
        """

        # ----------------------------------------------------
        # Build evidence description.
        # ----------------------------------------------------

        if malicious_ip:

            evidence = (
                f"The source IP {ip} has a malicious "
                f"reputation with an abuse score of "
                f"{abuse_score}."
            )

        else:

            evidence = (
                f"The source IP {ip} was not identified "
                f"as malicious by the available IOC intelligence."
            )


        # ----------------------------------------------------
        # Build final deterministic explanation.
        # ----------------------------------------------------

        explanation = (
            f"{severity} security incident detected. "
            f"The threat score is {score} and the "
            f"detected attack classification is {attack}. "
            f"ML confidence is {confidence:.2f}. "
            f"{evidence} "
            f"Recommended action: {recommendation}"
        )


        logger.info(
            "LLM SERVICE | "
            "Fallback security explanation generated"
        )


        return explanation