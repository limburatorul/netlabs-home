"""
Sample statistics for Net Labs Home's screenshots: a week of a made-up home, written into an empty data folder
before the server starts (python seed.py <data folder>). Nothing here is anyone's: the names are well-known sites and
trackers, the devices are 192.168.1.20 and up.
"""
import datetime, json, os, random, sys

random.seed(7)
folder = sys.argv[1]
os.makedirs(folder, exist_ok=True)
now = datetime.datetime.now().replace(minute=0, second=0, microsecond=0)
start = (now - datetime.timedelta(days=6)).replace(hour=0)

ASKED = ['www.google.com', 'apple.com', 'api.github.com', 'www.youtube.com', 'netflix.com', 'www.wikipedia.org', 'outlook.office365.com',
         'time.windows.com', 'play.googleapis.com', 'spotify.com', 'www.reddit.com', 'cdn.jsdelivr.net', 'weather.com', 'www.bbc.co.uk']
BLOCKED = ['googleads.g.doubleclick.net', 'www.google-analytics.com', 'app-measurement.com', 'graph.facebook.com', 'ads.youtube.com',
           'telemetry.microsoft.com', 'analytics.tiktok.com', 'sentry.io', 'scorecardresearch.com', 'adservice.google.com']
LISTS = [('AdGuard DNS filter', 46), ('HaGeZi Multi PRO', 31), ('HaGeZi Threat Intelligence Feeds', 6), ('Blocked service: TikTok', 9), ('Blocked service: YouTube', 6), ('Hours without internet', 2)]
DEVICES = [('192.168.1.20', 30), ('192.168.1.21', 22), ('192.168.1.22', 17), ('192.168.1.23', 14), ('192.168.1.24', 9), ('192.168.1.25', 5), ('192.168.1.26', 3)]
UPSTREAMS = [('https://1.1.1.1/dns-query', 62, 21.0), ('https://9.9.9.9/dns-query', 38, 34.0)]
# how busy each hour of a day is: quiet at night, a peak in the evening
SHAPE = [2, 1, 1, 1, 1, 2, 5, 9, 12, 11, 10, 11, 13, 12, 11, 12, 14, 17, 20, 22, 19, 14, 8, 4]

def split(total, weights):
    """total shared out by the weights, with a little noise; whole numbers that add up to it."""
    noisy = [w * random.uniform(.8, 1.2) for w in weights]
    parts = [int(total * n / sum(noisy)) for n in noisy]
    parts[0] += total - sum(parts)
    return parts

hours, days, home = [], [], []
t = start
while t <= now:
    q = int(SHAPE[t.hour] * random.uniform(34, 52) * (1.25 if t.weekday() >= 5 else 1))
    b = int(q * random.uniform(.15, .24))
    hours.append({'Start': t.isoformat(), 'Queries': q, 'Blocked': b, 'Ms': q * random.uniform(9, 19)})
    t += datetime.timedelta(hours=1)

day = start
while day <= now:
    mine = [h for h in hours if h['Start'][:10] == day.date().isoformat()]
    q, b = sum(h['Queries'] for h in mine), sum(h['Blocked'] for h in mine)
    asked = dict(zip(ASKED, split(q - b, [len(ASKED) - i for i in range(len(ASKED))])))
    blocked = dict(zip(BLOCKED, split(b, [len(BLOCKED) - i for i in range(len(BLOCKED))])))
    asked.update(blocked)   # a blocked name was asked too
    by_list = dict(zip([l for l, _ in LISTS], split(b, [w for _, w in LISTS])))
    days.append({'Date': day.isoformat(), 'Queried': asked, 'Blocked': blocked, 'Lists': by_list})
    per_device = split(q, [w for _, w in DEVICES])
    answered = int((q - b) * .55)   # the rest came from the cache
    per_upstream = split(answered, [w for _, w, _ in UPSTREAMS])
    home.append({
        'Date': day.isoformat(),
        'Devices': {a: [n, int(n * random.uniform(.12, .26))] for (a, _), n in zip(DEVICES, per_device)},
        'Upstreams': {u: [n, n * ms * random.uniform(.9, 1.1)] for (u, _, ms), n in zip(UPSTREAMS, per_upstream)},
        'SafeSearch': int(q * .012), 'Services': by_list['Blocked service: TikTok'] + by_list['Blocked service: YouTube'],
        'Offline': by_list['Hours without internet'], 'Cached': q - b - answered,
    })
    day += datetime.timedelta(days=1)

json.dump({'Hours': hours, 'Days': days}, open(os.path.join(folder, 'dns-stats.json'), 'w'))
json.dump({'Days': home}, open(os.path.join(folder, 'stats-home.json'), 'w'))
print(f'{len(hours)} hours, {len(days)} days, {sum(h["Queries"] for h in hours):,} queries')
