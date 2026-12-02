"""
Usage:
    netsleuth.py info <capture.pcap>
    netsleuth.py --version
    netsleuth.py ( -h | --help)

Options:
    -h --help   Show this screen
    --version   Show version
"""

from docopt import docopt
from pyfiglet import Figlet
from rich.align import Align
from rich.console import Console, Group
from rich.panel import Panel
from rich.text import Text

if __name__ == '__main__':
    banner = Text(Figlet(font="ansi_shadow").renderText("Netsleuth"), style="bold bright_green")
    tagline = Text("A network analyser", style="bold bright_cyan")
    content = Group(Align.center(banner), Align.center(tagline))
    Console().print(Panel.fit(content, border_style="bright_cyan", padding=(1, 2)))

    args = docopt(__doc__, version='Netsleuth 0.1.0')
    print(args)
