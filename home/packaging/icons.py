"""
Makes home/wwwroot/icons.json: the blocked services' logos, from Simple Icons (https://simpleicons.org, CC0 1.0).

  python icons.py <an empty folder to download into>

Each logo is one SVG path on a 24x24 grid, with the brand's colour. A service Simple Icons doesn't have (it takes a
logo out when its owner asks) keeps the round sign with its initial that the interface draws. The logos are their
owners' trademarks, shown only to name the services.
"""
import json, os, re, sys, urllib.request

# our service id -> Simple Icons' slug
SLUGS = {
    'facebook': 'facebook', 'instagram': 'instagram', 'threads': 'threads', 'tiktok': 'tiktok', 'x': 'x', 'snapchat': 'snapchat',
    'reddit': 'reddit', 'pinterest': 'pinterest', 'bluesky': 'bluesky', 'tumblr': 'tumblr', 'vk': 'vk', '9gag': '9gag',
    'whatsapp': 'whatsapp', 'telegram': 'telegram', 'discord': 'discord', 'signal': 'signal', 'viber': 'viber', 'wechat': 'wechat',
    'youtube': 'youtube', 'netflix': 'netflix', 'twitch': 'twitch', 'max': 'hbomax', 'spotify': 'spotify', 'vimeo': 'vimeo',
    'dailymotion': 'dailymotion', 'kick': 'kick',
    'steam': 'steam', 'epicgames': 'epicgames', 'roblox': 'roblox', 'playstation': 'playstation', 'riot': 'riotgames',
    'blizzard': 'battledotnet', 'ea': 'ea', 'ubisoft': 'ubisoft', 'gog': 'gogdotcom', 'rockstar': 'rockstargames', 'supercell': 'supercell',
    'claude': 'claude', 'gemini': 'googlegemini', 'deepseek': 'deepseek', 'perplexity': 'perplexity', 'metaai': 'metaai',
    'ebay': 'ebay', 'aliexpress': 'aliexpress', 'tinder': 'tinder', 'badoo': 'badoo', 'betfair': 'betfair',
}
BASE = 'https://cdn.jsdelivr.net/npm/simple-icons@{}/'


def get(url):
    with urllib.request.urlopen(url, timeout=30) as r:
        return r.read().decode('utf-8')


def main(folder):
    os.makedirs(folder, exist_ok=True)
    version = json.loads(get('https://data.jsdelivr.com/v1/package/npm/simple-icons'))['tags']['latest']
    base = BASE.format(version)
    colours = {i['slug']: i['hex'] for i in json.loads(get(base + 'data/simple-icons.json'))}
    icons, missing = {}, []
    for ours, slug in sorted(SLUGS.items()):
        if slug not in colours:
            missing.append(ours)
            continue
        svg = get(f'{base}icons/{slug}.svg')
        with open(os.path.join(folder, slug + '.svg'), 'w', encoding='utf-8') as f:
            f.write(svg)
        # Only the one path is taken, and only if it is nothing but path data: the file itself never reaches a page.
        paths = re.findall(r'<path d="([^"]+)"', svg)
        if len(paths) != 1 or not re.fullmatch(r'[MmLlHhVvCcSsQqTtAaZz0-9eE .,+-]+', paths[0]) or not re.fullmatch(r'[0-9A-Fa-f]{6}', colours[slug]):
            missing.append(ours)
            continue
        icons[ours] = {'d': paths[0], 'c': '#' + colours[slug].lower()}
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'wwwroot', 'icons.json')
    with open(out, 'w', encoding='utf-8', newline='\n') as f:
        json.dump({'source': f'Simple Icons {version}, CC0 1.0', 'icons': icons}, f, separators=(',', ':'), sort_keys=True)
    print(f'{len(icons)} logos from Simple Icons {version}, {os.path.getsize(out) // 1024} KB; without one: {", ".join(missing) or "none"}')


if __name__ == '__main__':
    main(sys.argv[1])
