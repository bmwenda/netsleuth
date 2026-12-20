import csv
from pathlib import Path
from typing import Iterable, Sequence

class Reporter:
    def __init__(self, out_file: str) -> None:
        self.out_file = Path(out_file)

    def to_csv(self, headers: Sequence[str], rows: Iterable[Sequence[object]]) -> None:
        self.out_file.parent.mkdir(parents=True, exist_ok=True)

        with self.out_file.open('w', newline='', encoding='utf-8') as csv_file:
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
