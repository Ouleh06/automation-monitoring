"""Eigen module voor het genereren van real-time grafieken."""

import io

try:
    from matplotlib.figure import Figure
    HEEFT_MATPLOTLIB = True
except ImportError:
    HEEFT_MATPLOTLIB = False


def bereken_gemiddelde(waarden):
    """Bereken het gemiddelde van een lijst getallen.

    >>> bereken_gemiddelde([10.0, 20.0, 30.0])
    20.0
    >>> bereken_gemiddelde([])
    0.0
    """
    if not waarden:
        return 0.0
    return round(sum(waarden) / len(waarden), 2)


def _maak_svg_grafiek(hostname, tijden, cpu_lijst, ram_lijst, schijf_lijst):
    """Teken een live SVG-grafiek met CPU, RAM en Schijf."""
    panelen = [
        (0, cpu_lijst, f'{hostname} - CPU %', '#5eead4'),
        (370, ram_lijst, f'{hostname} - RAM %', '#60a5fa'),
        (740, schijf_lijst, f'{hostname} - Schijf %', '#fbbf24'),
    ]
    delen = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1100 260" width="1100" height="260">',
        '<rect width="1100" height="260" fill="#141f30"/>',
    ]
    for ox, waarden, titel, kleur in panelen:
        delen.append(
            f'<rect x="{ox+15}" y="35" width="335" height="190" '
            f'fill="#0f1a2a" stroke="#273449"/>'
        )
        delen.append(
            f'<text x="{ox+182}" y="22" fill="#eef4ff" font-family="Arial" '
            f'font-size="13" text-anchor="middle">{titel}</text>'
        )
        for pct in (0, 25, 50, 75, 100):
            y = 225 - int(pct * 1.9)
            delen.append(
                f'<line x1="{ox+15}" y1="{y}" x2="{ox+350}" y2="{y}" '
                f'stroke="#273449" stroke-dasharray="3"/>'
            )
            delen.append(
                f'<text x="{ox+10}" y="{y+4}" fill="#a7b4c9" font-family="Arial" '
                f'font-size="9" text-anchor="end">{pct}</text>'
            )
        n = max(len(waarden) - 1, 1)
        punten = []
        for idx, val in enumerate(waarden):
            x = ox + 25 + int(idx * 315 / n)
            y = 225 - int(min(max(val, 0), 100) * 1.9)
            punten.append(f'{x},{y}')
            delen.append(f'<circle cx="{x}" cy="{y}" r="3.5" fill="{kleur}"/>')
        delen.append(
            f'<polyline fill="none" stroke="{kleur}" '
            f'stroke-width="2" points="{" ".join(punten)}"/>'
        )
        if tijden:
            delen.append(
                f'<text x="{ox+25}" y="245" fill="#a7b4c9" '
                f'font-family="Arial" font-size="10">{tijden[0]}</text>'
            )
            delen.append(
                f'<text x="{ox+340}" y="245" fill="#a7b4c9" font-family="Arial" '
                f'font-size="10" text-anchor="end">{tijden[-1]}</text>'
            )
    delen.append('</svg>')
    return ''.join(delen).encode('utf-8'), 'image/svg+xml'


def maak_agent_grafiek(hostname, tijden, cpu_lijst, ram_lijst, schijf_lijst):
    """Genereer real-time lijngrafieken (CPU, RAM, Schijf) en geef (bytes, mimetype) terug."""
    if not HEEFT_MATPLOTLIB:
        return _maak_svg_grafiek(hostname, tijden, cpu_lijst, ram_lijst, schijf_lijst)

    fig = Figure(figsize=(11, 3.2), facecolor='#141f30')
    assen = fig.subplots(1, 3)

    for ax, waarden, titel, kleur in [
        (assen[0], cpu_lijst, f'{hostname} - CPU %', '#5eead4'),
        (assen[1], ram_lijst, f'{hostname} - RAM %', '#60a5fa'),
        (assen[2], schijf_lijst, f'{hostname} - Schijf %', '#fbbf24'),
    ]:
        ax.set_facecolor('#0f1a2a')
        ax.plot(tijden, waarden, marker='o', linewidth=2, color=kleur)
        ax.set_title(titel, color='#eef4ff', fontsize=11, pad=8)
        ax.set_ylim(0, 100)
        ax.tick_params(axis='x', colors='#a7b4c9', rotation=35, labelsize=8)
        ax.tick_params(axis='y', colors='#a7b4c9', labelsize=8)
        for rand in ax.spines.values():
            rand.set_color('#273449')
        ax.grid(True, color='#273449', linestyle='--', linewidth=0.6)

    fig.tight_layout()
    buffer = io.BytesIO()
    fig.savefig(buffer, format='png', facecolor=fig.get_facecolor())
    return buffer.getvalue(), 'image/png'
