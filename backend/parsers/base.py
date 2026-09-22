"""Base abstract parser interface for heterogeneous log files."""
import logging
from abc import ABC, abstractmethod
from typing import Any, Dict, Iterator, List, Optional, TextIO

logger = logging.getLogger(__name__)


class BaseLogParser(ABC):
    """Abstract Base Class for all security log parsers."""
    
    source_type_name: str = "generic"

    @abstractmethod
    def parse_line(self, line: str, line_number: int = 0) -> Optional[Dict[str, Any]]:
        """
        Parse a single raw log line into a token dictionary.
        Returns None for empty lines, or a dictionary containing extracted fields.
        On malformed line, returns a dict with `status="partial_error"`.
        """
        pass

    def parse_stream(self, stream: Iterator[str]) -> Iterator[Dict[str, Any]]:
        """Stream parser yielding parsed token dictionaries."""
        for line_num, line in enumerate(stream, start=1):
            line_str = line.strip()
            if not line_str or line_str.startswith("#"):
                continue
            try:
                result = self.parse_line(line_str, line_num)
                if result:
                    yield result
            except Exception as e:
                logger.warning(f"Error parsing line {line_num}: {e}")
                yield {
                    "status": "partial_error",
                    "raw_log": line_str,
                    "line_number": line_num,
                    "error": str(e)
                }

    def parse_text(self, text_content: str) -> List[Dict[str, Any]]:
        """Parse raw multiline string."""
        return list(self.parse_stream(iter(text_content.splitlines())))
