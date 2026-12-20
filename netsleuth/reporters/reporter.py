import csv
from pathlib import Path
from typing import Dict, Iterable, Sequence

from netsleuth.utils.console_print import console_error

class Reporter:
    def __init__(self, out_file: str) -> None:
        self.out_file = Path(out_file)

    def to_csv(self, headers: Sequence[str], rows: Iterable[Sequence[object]]) -> bool:
        try:
            self.out_file.parent.mkdir(parents=True, exist_ok=True)

            with open(self.out_file, 'w', newline='') as csv_file:
                writer = csv.writer(
                    csv_file,
                    delimiter=',',
                    quotechar='"',
                    quoting=csv.QUOTE_MINIMAL, # ensure fields with commas/newlines are quoted
                    escapechar='\\',
                    lineterminator='\n'
                )

                writer.writerow(headers)
                writer.writerows(rows)

            return True
        except Exception as e:
            console_error(str(e))
            return False
