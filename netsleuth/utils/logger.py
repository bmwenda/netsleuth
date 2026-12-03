import logging

def log(outfile: str, message: str) -> None:
    logging.basicConfig(
        filename=outfile,
        filemode='w',
        format='%(message)s',
        level=logging.INFO
    )
    logging.info(message)
