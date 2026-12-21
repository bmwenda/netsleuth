import logging
from pathlib import Path


def log(outfile: str, message: str) -> None:
    Path(outfile).parent.mkdir(parents=True, exist_ok=True)

    logging.basicConfig(
        filename=outfile,
        filemode='w',
        format='%(message)s',
        level=logging.INFO
    )
    logging.info(message)
