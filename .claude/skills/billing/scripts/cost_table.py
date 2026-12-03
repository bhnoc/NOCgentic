#!/usr/bin/env python3
"""Per-day AWS cost table by service for the Black Hat NOC project.

    python3 cost_table.py --start 2026-08-01 --end 2026-08-08

`--end` is EXCLUSIVE, matching the Cost Explorer API: to cover through 8/7 inclusive,
pass --end 2026-08-08.

EC2 comes from a Project=blackhatnoc tag-filtered query; S3 / Athena+Glue / Lambda / misc
come from the unfiltered account totals, because the S3 bucket is untagged and everything
non-EC2 in this account is 100% attributable to blackhatnoc. See SKILL.md gotchas 2 and 5 --
re-verify that attribution assumption before trusting the output.

Offline/replay use (no AWS calls, for testing or re-rendering a saved pull):

    python3 cost_table.py --from-json unfiltered.json tagged.json

Writing the raw pulls out for later is --save-dir; it defaults to the repo's temp/, never /tmp.
"""
import argparse
import json
import os
import sys

# CE service names that belong in the EC2 column. Sourced from the tag-filtered pull only.
EC2_RELATED = {
    'Amazon Elastic Compute Cloud - Compute',
    'EC2 - Other',
    'Amazon Virtual Private Cloud',
}
COLS = ['EC2', 'S3', 'Athena', 'Lambda', 'Misc']


def fetch(start, end, profile, tag_filter=None):
    """One get_cost_and_usage call, DAILY UnblendedCost grouped by SERVICE."""
    import boto3
    session = boto3.Session(profile_name=profile)
    # Cost Explorer is a global service with a us-east-1 endpoint, regardless of where
    # the billed resources actually live.
    ce = session.client('ce', region_name='us-east-1')
    kwargs = {
        'TimePeriod': {'Start': start, 'End': end},
        'Granularity': 'DAILY',
        'Metrics': ['UnblendedCost'],
        'GroupBy': [{'Type': 'DIMENSION', 'Key': 'SERVICE'}],
    }
    if tag_filter:
        kwargs['Filter'] = {'Tags': {'Key': 'Project', 'Values': [tag_filter]}}
    return ce.get_cost_and_usage(**kwargs)


def assemble(unfiltered, tagged):
    """Merge the two pulls into {date: {column: amount}}."""
    rows = {}
    for period in unfiltered['ResultsByTime']:
        d = period['TimePeriod']['Start']
        rows[d] = {c: 0.0 for c in COLS}
        for g in period['Groups']:
            svc = g['Keys'][0]
            amt = float(g['Metrics']['UnblendedCost']['Amount'])
            if svc == 'Amazon Simple Storage Service':
                rows[d]['S3'] += amt
            elif svc == 'AWS Lambda':
                rows[d]['Lambda'] += amt
            elif svc in ('Amazon Athena', 'AWS Glue'):
                rows[d]['Athena'] += amt
            elif svc in EC2_RELATED:
                pass  # taken from the tagged pull instead -- see SKILL.md gotcha 3
            else:
                rows[d]['Misc'] += amt  # KMS, Secrets Manager, CloudWatch, Route53, ...

    for period in tagged['ResultsByTime']:
        d = period['TimePeriod']['Start']
        rows.setdefault(d, {c: 0.0 for c in COLS})
        rows[d]['EC2'] = sum(
            float(g['Metrics']['UnblendedCost']['Amount'])
            for g in period['Groups'] if g['Keys'][0] in EC2_RELATED
        )
    return rows


def render(rows):
    """Markdown table, one row per day, plus a total row."""
    out = ['| Date | EC2 | S3 | Athena+Glue | Lambda | Misc | Daily Total |',
           '|---|---:|---:|---:|---:|---:|---:|']
    totals = {c: 0.0 for c in COLS}
    grand = 0.0
    for d in sorted(rows):
        r = rows[d]
        day = sum(r.get(c, 0.0) for c in COLS)
        grand += day
        for c in COLS:
            totals[c] += r.get(c, 0.0)
        out.append('| %s | %.2f | %.2f | %.2f | %.2f | %.2f | **%.2f** |' % (
            d, r.get('EC2', 0.0), r['S3'], r['Athena'], r['Lambda'], r['Misc'], day))
    out.append('| **Total** | %.2f | %.2f | %.2f | %.2f | %.2f | **%.2f** |' % (
        totals['EC2'], totals['S3'], totals['Athena'],
        totals['Lambda'], totals['Misc'], grand))
    return '\n'.join(out)


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--start', help='inclusive start date, YYYY-MM-DD')
    p.add_argument('--end', help='EXCLUSIVE end date, YYYY-MM-DD')
    p.add_argument('--profile', default=os.environ.get('NOCG_AWS_PROFILE'),
                   help='AWS profile with Cost Explorer access (default: $NOCG_AWS_PROFILE)')
    p.add_argument('--tag', default='blackhatnoc', help='Project tag value for the EC2 pull')
    p.add_argument('--from-json', nargs=2, metavar=('UNFILTERED', 'TAGGED'),
                   help='render from two saved get-cost-and-usage responses, no AWS calls')
    p.add_argument('--save-dir', help='write the raw pulls here (default: the repo temp/)')
    args = p.parse_args()
    if not args.from_json and not args.profile:
        p.error('set --profile or NOCG_AWS_PROFILE (needs Cost Explorer access)')

    if args.from_json:
        with open(args.from_json[0]) as f:
            unfiltered = json.load(f)
        with open(args.from_json[1]) as f:
            tagged = json.load(f)
    else:
        if not (args.start and args.end):
            p.error('--start and --end are required unless --from-json is given')
        unfiltered = fetch(args.start, args.end, args.profile)
        tagged = fetch(args.start, args.end, args.profile, tag_filter=args.tag)
        # Scratch goes in the repo's temp/, never /tmp.
        here = os.path.dirname(os.path.abspath(__file__))
        save = args.save_dir or os.path.join(here, '..', '..', '..', '..', 'temp')
        try:
            os.makedirs(save, exist_ok=True)
            for name, blob in (('ce-all.json', unfiltered), ('ce-by-service.json', tagged)):
                with open(os.path.join(save, name), 'w') as f:
                    json.dump(blob, f, indent=2, default=str)
            print('raw pulls saved to %s' % os.path.normpath(save), file=sys.stderr)
        except OSError as e:
            print('could not save raw pulls (%s); continuing' % e, file=sys.stderr)

    print(render(assemble(unfiltered, tagged)))


if __name__ == '__main__':
    main()
