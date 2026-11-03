#! /usr/bin/env python3

"""
Sherlock: Find Usernames Across Social Networks Module

This module contains the main logic to search for usernames at social
networks.
"""

import sys

try:
    from sherlock_project.__init__ import import_error_test_var # noqa: F401
except ImportError:
    print("Did you run Sherlock with `python3 sherlock/sherlock.py ...`?")
    print("This is an outdated method. Please see https://sherlockproject.xyz/installation for up to date instructions.")
    sys.exit(1)

import csv
import json
import secrets
import signal
import pandas as pd
import os
import re
from argparse import ArgumentParser, RawDescriptionHelpFormatter
from json import loads as json_loads
from time import monotonic
from typing import Optional

import requests
from requests_futures.sessions import FuturesSession

from sherlock_project.__init__ import (
    __longname__,
    __shortname__,
    __version__,
    forge_api_latest_release,
)

from sherlock_project.result import QueryStatus
from sherlock_project.result import QueryResult
from sherlock_project.notify import QueryNotify
from sherlock_project.notify import QueryNotifyPrint
from sherlock_project.sites import SitesInformation
from colorama import init
from argparse import ArgumentTypeError


class SherlockFuturesSession(FuturesSession):
    def request(self, method, url, hooks=None, *args, **kwargs):
        """Request URL.

        This extends the FuturesSession request method to calculate a response
        time metric to each request.

        It is taken (almost) directly from the following Stack Overflow answer:
        https://github.com/ross/requests-futures#working-in-the-background

        Keyword Arguments:
        self                   -- This object.
        method                 -- String containing method desired for request.
        url                    -- String containing URL for request.
        hooks                  -- Dictionary containing hooks to execute after
                                  request finishes.
        args                   -- Arguments.
        kwargs                 -- Keyword arguments.

        Return Value:
        Request object.
        """
        # Record the start time for the request.
        if hooks is None:
            hooks = {}
        start = monotonic()

        def response_time(resp, *args, **kwargs):
            """Response Time Hook.

            Keyword Arguments:
            resp                   -- Response object.
            args                   -- Arguments.
            kwargs                 -- Keyword arguments.

            Return Value:
            Nothing.
            """
            resp.elapsed = monotonic() - start


        # Install hook to execute when response completes.
        # Make sure that the time measurement hook is first, so we will not
        # track any later hook's execution time.
        try:
            if isinstance(hooks["response"], list):
                hooks["response"].insert(0, response_time)
            elif isinstance(hooks["response"], tuple):
                # Convert tuple to list and insert time measurement hook first.
                hooks["response"] = list(hooks["response"])
                hooks["response"].insert(0, response_time)
            else:
                # Must have previously contained a single hook function,
                # so convert to list.
                hooks["response"] = [response_time, hooks["response"]]
        except KeyError:
            # No response hook was already defined, so install it ourselves.
            hooks["response"] = [response_time]

        return super(SherlockFuturesSession, self).request(
            method, url, hooks=hooks, *args, **kwargs
        )


def get_response(request_future, error_type, social_network):
    # Default for Response object if some failure occurs.
    response = None

    error_context = "General Unknown Error"
    exception_text = None
    try:
        response = request_future.result()
        if response.status_code:
            # Status code exists in response object
            error_context = None
    except requests.exceptions.HTTPError as errh:
        error_context = "HTTP Error"
        exception_text = str(errh)
    except requests.exceptions.ProxyError as errp:
        error_context = "Proxy Error"
        exception_text = str(errp)
    except requests.exceptions.ConnectionError as errc:
        error_context = "Error Connecting"
        exception_text = str(errc)
    except requests.exceptions.Timeout as errt:
        error_context = "Timeout Error"
        exception_text = str(errt)
    except requests.exceptions.RequestException as err:
        error_context = "Unknown Error"
        exception_text = str(err)
    except UnicodeError as err:
        error_context = "Encoding Error"
        exception_text = str(err)

    return response, error_context, exception_text


# As WAFs advance and evolve, they will occasionally block Sherlock and
# lead to false positives and negatives. Fingerprints should be added
# here to filter results that fail to bypass WAFs. Fingerprints should
# be highly targetted. Comment at the end of each fingerprint to
# indicate target and date fingerprinted.
WAF_HIT_MESSAGES = [
    r'.loading-spinner{visibility:hidden}body.no-js .challenge-running{display:none}body.dark{background-color:#222;color:#d9d9d9}body.dark a{color:#fff}body.dark a:hover{color:#ee730a;text-decoration:underline}body.dark .lds-ring div{border-color:#999 transparent transparent}body.dark .font-red{color:#b20f03}body.dark', # 2024-05-13 Cloudflare
    r'<span id="challenge-error-text">', # 2024-11-11 Cloudflare error page
    r'AwsWafIntegration.forceRefreshToken', # 2024-11-11 Cloudfront (AWS)
    r'{return l.onPageView}}),Object.defineProperty(r,"perimeterxIdentifiers",{enumerable:' # 2024-04-09 PerimeterX / Human Security
]


def classify_status(net_info, error_type, social_network, r, error_text):
    """Classify Response.

    Pure function: given a site's detection rules and an already-completed
    response, decides CLAIMED / AVAILABLE / UNKNOWN / WAF. This is the exact
    decision logic the main sherlock() loop uses, pulled out on its own so
    the canary verification pass (see verify_claims()) can run the identical
    classification against a second, known-fake username and compare notes.

    Keyword Arguments:
    net_info               -- Site definition dict (from data.json).
    error_type              -- List of detection method names for this site.
    social_network          -- String name of the site, only used in the
                               "unknown error type" message.
    r                       -- Response object, or None if the request failed.
    error_text              -- Error context string if get_response() caught
                               an exception, else None.

    Return Value:
    Tuple of (QueryStatus, error_context_or_None).
    """
    query_status = QueryStatus.UNKNOWN
    error_context = None

    if error_text is not None:
        error_context = error_text

    elif any(hitMsg in r.text for hitMsg in WAF_HIT_MESSAGES):
        query_status = QueryStatus.WAF

    else:
        if any(errtype not in ["message", "status_code", "response_url"] for errtype in error_type):
            error_context = f"Unknown error type '{error_type}' for {social_network}"
            query_status = QueryStatus.UNKNOWN
        else:
            if "message" in error_type:
                # error_flag True denotes no error found in the HTML
                # error_flag False denotes error found in the HTML
                error_flag = True
                errors = net_info.get("errorMsg")
                # errors will hold the error message
                # it can be string or list
                # by isinstance method we can detect that
                # and handle the case for strings as normal procedure
                # and if its list we can iterate the errors
                if isinstance(errors, str):
                    # Checks if the error message is in the HTML
                    # if error is present we will set flag to False
                    if errors in r.text:
                        error_flag = False
                else:
                    # If it's list, it will iterate all the error message
                    for error in errors:
                        if error in r.text:
                            error_flag = False
                            break
                if error_flag:
                    query_status = QueryStatus.CLAIMED
                else:
                    query_status = QueryStatus.AVAILABLE

            if "status_code" in error_type and query_status is not QueryStatus.AVAILABLE:
                error_codes = net_info.get("errorCode")
                query_status = QueryStatus.CLAIMED

                # Type consistency, allowing for both singlets and lists in manifest
                if isinstance(error_codes, int):
                    error_codes = [error_codes]

                if error_codes is not None and r.status_code in error_codes:
                    query_status = QueryStatus.AVAILABLE
                elif r.status_code >= 300 or r.status_code < 200:
                    query_status = QueryStatus.AVAILABLE

            if "response_url" in error_type and query_status is not QueryStatus.AVAILABLE:
                # For this detection method, we have turned off the redirect.
                # So, there is no need to check the response URL: it will always
                # match the request.  Instead, we will ensure that the response
                # code indicates that the request was successful (i.e. no 404, or
                # forward to some odd redirect).
                if 200 <= r.status_code < 300:
                    query_status = QueryStatus.CLAIMED
                else:
                    query_status = QueryStatus.AVAILABLE

    return query_status, error_context


def canary_username() -> str:
    """Generate A Canary Username.

    Returns a username that is, for all practical purposes, guaranteed not to
    be registered anywhere: a random 24-character hex string prefixed so it
    reads clearly as a probe if it ever shows up in a log somewhere.

    Return Value:
    String containing the canary username for this run.
    """
    return "sherlock-canary-" + secrets.token_hex(12)


def verify_claims(
    claimed: list[tuple[str, dict]],
    query_notify: "QueryNotify",
    proxy: Optional[str] = None,
    timeout: int = 60,
) -> None:
    """Verify Claimed Results.

    For every site that came back CLAIMED, fire the exact same request
    against that site a second time, but for a random username that cannot
    possibly be registered. If the site says THAT is claimed too, its
    detection method can't actually tell a real account from a missing one
    for this query (a soft-404 page, a decommissioned instance that 200s
    everything, an over-eager WAF challenge page, etc) -- so the original
    result's confidence is set to "low" instead of being reported as a
    confident hit. If the canary comes back AVAILABLE (or anything other
    than CLAIMED), the original result is corroborated and marked "high".

    This is deliberately a second, separate pass rather than folded into the
    main sherlock() loop: it only ever touches sites that already came back
    CLAIMED, so a user who never passes --verify pays no extra requests at
    all, and a run that does use it is easy to reason about (one canary
    probe per claimed site, nothing more).

    Keyword Arguments:
    claimed                -- List of (social_network, net_info) tuples for
                              every site whose result was CLAIMED.
    query_notify            -- QueryNotify object; used only to report
                               progress for the verification pass.
    proxy                   -- String indicating the proxy URL.
    timeout                 -- Time in seconds to wait before timing out
                               request.

    Return Value:
    Nothing. Each net_info's "status" QueryResult is updated in place with
    its confidence field set to "high" or "low".
    """
    if not claimed:
        return

    canary = canary_username()
    query_notify.verify_start(len(claimed))

    underlying_session = requests.session()
    max_workers = min(20, len(claimed))
    session = SherlockFuturesSession(max_workers=max_workers, session=underlying_session)

    futures = {}
    for social_network, net_info in claimed:
        headers = {
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:129.0) Gecko/20100101 Firefox/129.0",
        }
        if "headers" in net_info:
            headers.update(net_info["headers"])

        url = interpolate_string(net_info["url"], canary.replace(' ', '%20'))
        request_payload = net_info.get("request_payload")
        if request_payload is not None:
            request_payload = interpolate_string(request_payload, canary)

        url_probe = net_info.get("urlProbe")
        url_probe = url if url_probe is None else interpolate_string(url_probe, canary)

        request_method = net_info.get("request_method")
        if request_method == "HEAD":
            request = session.head
        elif request_method == "POST":
            request = session.post
        elif request_method == "PUT":
            request = session.put
        elif net_info["errorType"] == "status_code":
            request = session.head
        else:
            request = session.get

        allow_redirects = net_info["errorType"] != "response_url"
        kwargs = dict(url=url_probe, headers=headers, allow_redirects=allow_redirects,
                      timeout=timeout, json=request_payload)
        if proxy is not None:
            kwargs["proxies"] = {"http": proxy, "https": proxy}

        futures[social_network] = (net_info, request(**kwargs))

    for social_network, (net_info, future) in futures.items():
        error_type = net_info["errorType"]
        if isinstance(error_type, str):
            error_type = [error_type]

        r, error_text, _exc = get_response(
            request_future=future, error_type=error_type, social_network=social_network
        )
        canary_status, _ctx = classify_status(net_info, error_type, social_network, r, error_text)

        result: QueryResult = net_info["result_ref"]
        result.confidence = "low" if canary_status == QueryStatus.CLAIMED else "high"
        query_notify.verify_update(result)

    query_notify.verify_finish()


def interpolate_string(input_object, username):
    if isinstance(input_object, str):
        return input_object.replace("{}", username)
    elif isinstance(input_object, dict):
        return {k: interpolate_string(v, username) for k, v in input_object.items()}
    elif isinstance(input_object, list):
        return [interpolate_string(i, username) for i in input_object]
    return input_object


def check_for_parameter(username):
    """checks if {?} exists in the username
    if exist it means that sherlock is looking for more multiple username"""
    return "{?}" in username


checksymbols = ["_", "-", "."]


def multiple_usernames(username):
    """replace the parameter with with symbols and return a list of usernames"""
    allUsernames = []
    for i in checksymbols:
        allUsernames.append(username.replace("{?}", i))
    return allUsernames


def sherlock(
    username: str,
    site_data: dict[str, dict[str, str]],
    query_notify: QueryNotify,
    dump_response: bool = False,
    proxy: Optional[str] = None,
    timeout: int = 60,
    verify: bool = False,
) -> dict[str, dict[str, str | QueryResult]]:
    """Run Sherlock Analysis.

    Checks for existence of username on various social media sites.

    Keyword Arguments:
    username               -- String indicating username that report
                              should be created against.
    site_data              -- Dictionary containing all of the site data.
    query_notify           -- Object with base type of QueryNotify().
                              This will be used to notify the caller about
                              query results.
    proxy                  -- String indicating the proxy URL
    timeout                -- Time in seconds to wait before timing out request.
                              Default is 60 seconds.
    verify                  -- If True, every CLAIMED result is re-checked with
                              a random, certainly-unregistered canary username
                              against the same site; a site whose detection
                              can't tell the two apart gets marked low
                              confidence instead of being reported as a
                              confident hit. See verify_claims().
                              Default is False (no extra requests).

    Return Value:
    Dictionary containing results from report. Key of dictionary is the name
    of the social network site, and the value is another dictionary with
    the following keys:
        url_main:      URL of main site.
        url_user:      URL of user on site (if account exists).
        status:        QueryResult() object indicating results of test for
                       account existence.
        http_status:   HTTP status code of query which checked for existence on
                       site.
        response_text: Text that came back from request.  May be None if
                       there was an HTTP error when checking for existence.
    """

    # Notify caller that we are starting the query.
    query_notify.start(username)

    # Normal requests
    underlying_session = requests.session()

    # Limit number of workers to 20.
    # This is probably vastly overkill.
    if len(site_data) >= 20:
        max_workers = 20
    else:
        max_workers = len(site_data)

    # Create multi-threaded session for all requests.
    session = SherlockFuturesSession(
        max_workers=max_workers, session=underlying_session
    )

    # Results from analysis of all sites
    results_total = {}

    # First create futures for all requests. This allows for the requests to run in parallel
    for social_network, net_info in site_data.items():
        # Results from analysis of this specific site
        results_site = {"url_main": net_info.get("urlMain")}

        # Record URL of main site

        # A user agent is needed because some sites don't return the correct
        # information since they think that we are bots (Which we actually are...)
        headers = {
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:129.0) Gecko/20100101 Firefox/129.0",
        }

        if "headers" in net_info:
            # Override/append any extra headers required by a given site.
            headers.update(net_info["headers"])

        # URL of user on site (if it exists)
        url = interpolate_string(net_info["url"], username.replace(' ', '%20'))

        # Don't make request if username is invalid for the site
        regex_check = net_info.get("regexCheck")
        if regex_check and re.search(regex_check, username) is None:
            # No need to do the check at the site: this username is not allowed.
            results_site["status"] = QueryResult(
                username, social_network, url, QueryStatus.ILLEGAL
            )
            results_site["url_user"] = ""
            results_site["http_status"] = ""
            results_site["response_text"] = ""
            query_notify.update(results_site["status"])
        else:
            # URL of user on site (if it exists)
            results_site["url_user"] = url
            url_probe = net_info.get("urlProbe")
            request_method = net_info.get("request_method")
            request_payload = net_info.get("request_payload")
            request = None

            if request_method is not None:
                if request_method == "GET":
                    request = session.get
                elif request_method == "HEAD":
                    request = session.head
                elif request_method == "POST":
                    request = session.post
                elif request_method == "PUT":
                    request = session.put
                else:
                    raise RuntimeError(f"Unsupported request_method for {url}")

            if request_payload is not None:
                request_payload = interpolate_string(request_payload, username)

            if url_probe is None:
                # Probe URL is normal one seen by people out on the web.
                url_probe = url
            else:
                # There is a special URL for probing existence separate
                # from where the user profile normally can be found.
                url_probe = interpolate_string(url_probe, username)

            if request is None:
                if net_info["errorType"] == "status_code":
                    # In most cases when we are detecting by status code,
                    # it is not necessary to get the entire body:  we can
                    # detect fine with just the HEAD response.
                    request = session.head
                else:
                    # Either this detect method needs the content associated
                    # with the GET response, or this specific website will
                    # not respond properly unless we request the whole page.
                    request = session.get

            if net_info["errorType"] == "response_url":
                # Site forwards request to a different URL if username not
                # found.  Disallow the redirect so we can capture the
                # http status from the original URL request.
                allow_redirects = False
            else:
                # Allow whatever redirect that the site wants to do.
                # The final result of the request will be what is available.
                allow_redirects = True

            # This future starts running the request in a new thread, doesn't block the main thread
            if proxy is not None:
                proxies = {"http": proxy, "https": proxy}
                future = request(
                    url=url_probe,
                    headers=headers,
                    proxies=proxies,
                    allow_redirects=allow_redirects,
                    timeout=timeout,
                    json=request_payload,
                )
            else:
                future = request(
                    url=url_probe,
                    headers=headers,
                    allow_redirects=allow_redirects,
                    timeout=timeout,
                    json=request_payload,
                )

            # Store future in data for access later
            net_info["request_future"] = future

        # Add this site's results into final dictionary with all the other results.
        results_total[social_network] = results_site

    # Open the file containing account links
    for social_network, net_info in site_data.items():
        # Retrieve results again
        results_site = results_total.get(social_network)

        # Retrieve other site information again
        url = results_site.get("url_user")
        status = results_site.get("status")
        if status is not None:
            # We have already determined the user doesn't exist here
            continue

        # Get the expected error type
        error_type = net_info["errorType"]
        if isinstance(error_type, str):
            error_type: list[str] = [error_type]

        # Retrieve future and ensure it has finished
        future = net_info["request_future"]
        r, error_text, exception_text = get_response(
            request_future=future, error_type=error_type, social_network=social_network
        )

        # Get response time for response of our request.
        try:
            response_time = r.elapsed
        except AttributeError:
            response_time = None

        # Attempt to get request information
        try:
            http_status = r.status_code
        except Exception:
            http_status = "?"
        try:
            response_text = r.text.encode(r.encoding or "UTF-8")
        except Exception:
            response_text = ""

        query_status, error_context = classify_status(
            net_info, error_type, social_network, r, error_text
        )

        if dump_response:
            print("+++++++++++++++++++++")
            print(f"TARGET NAME   : {social_network}")
            print(f"USERNAME      : {username}")
            print(f"TARGET URL    : {url}")
            print(f"TEST METHOD   : {error_type}")
            try:
                print(f"STATUS CODES  : {net_info['errorCode']}")
            except KeyError:
                pass
            print("Results...")
            try:
                print(f"RESPONSE CODE : {r.status_code}")
            except Exception:
                pass
            try:
                print(f"ERROR TEXT    : {net_info['errorMsg']}")
            except KeyError:
                pass
            print(">>>>> BEGIN RESPONSE TEXT")
            try:
                print(r.text)
            except Exception:
                pass
            print("<<<<< END RESPONSE TEXT")
            print("VERDICT       : " + str(query_status))
            print("+++++++++++++++++++++")

        # Notify caller about results of query.
        result: QueryResult = QueryResult(
            username=username,
            site_name=social_network,
            site_url_user=url,
            status=query_status,
            query_time=response_time,
            context=error_context,
        )
        query_notify.update(result)
        net_info["result_ref"] = result

        # Save status of request
        results_site["status"] = result

        # Save results from request
        results_site["http_status"] = http_status
        results_site["response_text"] = response_text

        # Add this site's results into final dictionary with all of the other results.
        results_total[social_network] = results_site

    if verify:
        claimed = [
            (social_network, net_info)
            for social_network, net_info in site_data.items()
            if "result_ref" in net_info and net_info["result_ref"].status == QueryStatus.CLAIMED
        ]
        verify_claims(claimed, query_notify, proxy=proxy, timeout=timeout)

    return results_total


def timeout_check(value):
    """Check Timeout Argument.

    Checks timeout for validity.

    Keyword Arguments:
    value                  -- Time in seconds to wait before timing out request.

    Return Value:
    Floating point number representing the time (in seconds) that should be
    used for the timeout.

    NOTE:  Will raise an exception if the timeout in invalid.
    """

    float_value = float(value)

    if float_value <= 0:
        raise ArgumentTypeError(
            f"Invalid timeout value: {value}. Timeout must be a positive number."
        )

    return float_value


def handler(signal_received, frame):
    """Exit gracefully without throwing errors

    Source: https://www.devdungeon.com/content/python-catch-sigint-ctrl-c
    """
    sys.exit(0)


def main():
    parser = ArgumentParser(
        formatter_class=RawDescriptionHelpFormatter,
        description=f"{__longname__} (Version {__version__})",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{__shortname__} v{__version__}",
        help="Display version information and dependencies.",
    )
    parser.add_argument(
        "--verbose",
        "-v",
        "-d",
        "--debug",
        action="store_true",
        dest="verbose",
        default=False,
        help="Display extra debugging information and metrics.",
    )
    parser.add_argument(
        "--folderoutput",
        "-fo",
        dest="folderoutput",
        help="If using multiple usernames, the output of the results will be saved to this folder.",
    )
    parser.add_argument(
        "--output",
        "-o",
        dest="output",
        help="If using single username, the output of the result will be saved to this file.",
    )
    parser.add_argument(
        "--csv",
        action="store_true",
        dest="csv",
        default=False,
        help="Create Comma-Separated Values (CSV) File.",
    )
    parser.add_argument(
        "--xlsx",
        action="store_true",
        dest="xlsx",
        default=False,
        help="Create the standard file for the modern Microsoft Excel spreadsheet (xlsx).",
    )
    parser.add_argument(
        "--site",
        action="append",
        metavar="SITE_NAME",
        dest="site_list",
        default=[],
        help="Limit analysis to just the listed sites. Add multiple options to specify more than one site.",
    )
    parser.add_argument(
        "--proxy",
        "-p",
        metavar="PROXY_URL",
        action="store",
        dest="proxy",
        default=None,
        help="Make requests over a proxy. e.g. socks5://127.0.0.1:1080",
    )
    parser.add_argument(
        "--dump-response",
        action="store_true",
        dest="dump_response",
        default=False,
        help="Dump the HTTP response to stdout for targeted debugging.",
    )
    parser.add_argument(
        "--json",
        "-j",
        metavar="JSON_FILE",
        dest="json_file",
        default=None,
        help="Load data from a JSON file or an online, valid, JSON file. Upstream PR numbers also accepted.",
    )
    parser.add_argument(
        "--timeout",
        action="store",
        metavar="TIMEOUT",
        dest="timeout",
        type=timeout_check,
        default=60,
        help="Time (in seconds) to wait for response to requests (Default: 60)",
    )
    parser.add_argument(
        "--print-all",
        action="store_true",
        dest="print_all",
        default=False,
        help="Output sites where the username was not found.",
    )
    parser.add_argument(
        "--print-found",
        action="store_true",
        dest="print_found",
        default=True,
        help="Output sites where the username was found (also if exported as file).",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        dest="no_color",
        default=False,
        help="Don't color terminal output",
    )
    parser.add_argument(
        "username",
        nargs="+",
        metavar="USERNAMES",
        action="store",
        help="One or more usernames to check with social networks. Check similar usernames using {?} (replace to '_', '-', '.').",
    )
    parser.add_argument(
        "--browse",
        "-b",
        action="store_true",
        dest="browse",
        default=False,
        help="Browse to all results on default browser.",
    )

    parser.add_argument(
        "--local",
        "-l",
        action="store_true",
        default=False,
        help="Force the use of the local data.json file.",
    )

    parser.add_argument(
        "--nsfw",
        action="store_true",
        default=False,
        help="Include checking of NSFW sites from default list.",
    )

    parser.add_argument(
        "--txt",
        action="store_true",
        dest="output_txt",
        default=False,
        help="Enable creation of a txt file",
    )

    parser.add_argument(
        "--ignore-exclusions",
        action="store_true",
        dest="ignore_exclusions",
        default=False,
        help="Ignore upstream exclusions (may return more false positives)",
    )

    parser.add_argument(
        "--verify",
        action="store_true",
        dest="verify",
        default=False,
        help=(
            "Re-check every CLAIMED result with a random, certainly-unregistered "
            "canary username against the same site, and mark results whose "
            "detection can't tell the two apart as low confidence instead of a "
            "confident hit. Doubles the requests sent to sites that claimed a hit; "
            "sends none to sites that didn't."
        ),
    )

    parser.add_argument(
        "--export-json",
        metavar="FILENAME",
        dest="export_json",
        default=None,
        help=(
            "Write a structured JSON report (username, site, status, confidence, "
            "url, http_status, query_time_s, context) to FILENAME. With multiple "
            "usernames, FILENAME is used as the extension instead (<username>.<FILENAME>)."
        ),
    )

    parser.add_argument(
        "--retry",
        metavar="N",
        type=int,
        dest="retry",
        default=0,
        help=(
            "Re-check sites that came back Unknown (timeout, connection error, "
            "rate limit) up to N more times before giving up on them. Sites "
            "already Claimed/Available/Illegal/WAF are left alone -- only the "
            "ones a transient error prevented from being classified at all are "
            "retried. Default is 0 (no retries)."
        ),
    )

    parser.add_argument(
        "--markdown",
        action="store_true",
        dest="markdown",
        default=False,
        help="Create a Markdown (.md) table report, written the same way --output/--folderoutput resolve every other format.",
    )

    args = parser.parse_args()

    if args.retry < 0:
        print("--retry must be 0 or a positive integer.")
        sys.exit(1)

    # If the user presses CTRL-C, exit gracefully without throwing errors
    signal.signal(signal.SIGINT, handler)

    # Check for newer version of Sherlock. If it exists, let the user know about it
    try:
        latest_release_raw = requests.get(forge_api_latest_release, timeout=10).text
        latest_release_json = json_loads(latest_release_raw)
        latest_remote_tag = latest_release_json["tag_name"]

        if latest_remote_tag[1:] != __version__:
            print(
                f"Update available! {__version__} --> {latest_remote_tag[1:]}"
                f"\n{latest_release_json['html_url']}"
            )

    except Exception as error:
        print(f"A problem occurred while checking for an update: {error}")

    # Make prompts
    if args.proxy is not None:
        print("Using the proxy: " + args.proxy)

    if args.no_color:
        # Disable color output.
        init(strip=True, convert=False)
    else:
        # Enable color output.
        init(autoreset=True)

    # Check if both output methods are entered as input.
    if args.output is not None and args.folderoutput is not None:
        print("You can only use one of the output methods.")
        sys.exit(1)

    # Create object with all information about sites we are aware of.
    try:
        if args.local:
            sites = SitesInformation(
                os.path.join(os.path.dirname(__file__), "resources/data.json"),
                honor_exclusions=False,
            )
        else:
            json_file_location = args.json_file
            if args.json_file:
                # If --json parameter is a number, interpret it as a pull request number
                if args.json_file.isnumeric():
                    pull_number = args.json_file
                    pull_url = f"https://api.github.com/repos/sherlock-project/sherlock/pulls/{pull_number}"
                    pull_request_raw = requests.get(pull_url, timeout=10).text
                    pull_request_json = json_loads(pull_request_raw)

                    # Check if it's a valid pull request
                    if "message" in pull_request_json:
                        print(f"ERROR: Pull request #{pull_number} not found.")
                        sys.exit(1)

                    head_commit_sha = pull_request_json["head"]["sha"]
                    json_file_location = f"https://raw.githubusercontent.com/sherlock-project/sherlock/{head_commit_sha}/sherlock_project/resources/data.json"

            sites = SitesInformation(
                data_file_path=json_file_location,
                honor_exclusions=not args.ignore_exclusions,
                do_not_exclude=args.site_list,
            )
    except Exception as error:
        print(f"ERROR:  {error}")
        sys.exit(1)

    if not args.nsfw:
        sites.remove_nsfw_sites(do_not_remove=args.site_list)

    # Create original dictionary from SitesInformation() object.
    # Eventually, the rest of the code will be updated to use the new object
    # directly, but this will glue the two pieces together.
    site_data_all = {site.name: site.information for site in sites}
    if args.site_list == []:
        # Not desired to look at a sub-set of sites
        site_data = site_data_all
    else:
        # User desires to selectively run queries on a sub-set of the site list.
        # Make sure that the sites are supported & build up pruned site database.
        site_data = {}
        site_missing = []
        for site in args.site_list:
            counter = 0
            for existing_site in site_data_all:
                if site.lower() == existing_site.lower():
                    site_data[existing_site] = site_data_all[existing_site]
                    counter += 1
            if counter == 0:
                # Build up list of sites not supported for future error message.
                site_missing.append(f"'{site}'")

        if site_missing:
            print(f"Error: Desired sites not found: {', '.join(site_missing)}.")

        if not site_data:
            sys.exit(1)

    # Create notify object for query results.
    query_notify = QueryNotifyPrint(
        result=None, verbose=args.verbose, print_all=args.print_all, browse=args.browse
    )

    # Run report on all specified users.
    all_usernames = []
    for username in args.username:
        if check_for_parameter(username):
            for name in multiple_usernames(username):
                all_usernames.append(name)
        else:
            all_usernames.append(username)

    # Check validity for single username output. This has to happen AFTER the
    # {?} wildcard is expanded above: a single "name{?}" argument looks like
    # one username here but turns into three (name_, name-, name.) by the
    # time the loop below runs. Checking len(args.username) (the old
    # behaviour) let that case slip through, and --output would then get
    # silently overwritten by each variant's results in turn, so only the
    # last of the three ever made it to disk.
    if args.output is not None and len(all_usernames) != 1:
        print(
            "You can only use --output with a single username "
            "(this includes a {?} wildcard, which expands to more than one)."
        )
        sys.exit(1)

    def output_path(filename, extension):
        """Resolve the output path for one username's report, honouring
        --output / --folderoutput consistently across every export format
        (previously --csv and --xlsx ignored both and always wrote to the
        current directory, and --xlsx additionally ignored --folderoutput).
        When --output is given, every format shares its directory and base
        name but keeps its own extension -- returning args.output verbatim
        for every format made --csv and --txt silently overwrite each other
        at the exact same path when both were requested together."""
        if args.output:
            base_noext, _ = os.path.splitext(args.output)
            return f"{base_noext}.{extension}"
        base = f"{filename}.{extension}"
        if args.folderoutput:
            os.makedirs(args.folderoutput, exist_ok=True)
            return os.path.join(args.folderoutput, base)
        return base

    for username in all_usernames:
        # When --retry is used, verification is deferred until after the retry
        # passes so a site that only succeeds on a retry still gets verified;
        # verify_claims() is called by hand afterwards in that case instead of
        # letting sherlock() run it internally on the first pass only.
        results = sherlock(
            username,
            site_data,
            query_notify,
            dump_response=args.dump_response,
            proxy=args.proxy,
            timeout=args.timeout,
            verify=False if args.retry else args.verify,
        )

        retry_attempt = 0
        while retry_attempt < args.retry:
            unknown_sites = {
                social_network: site_data[social_network]
                for social_network, site_result in results.items()
                if site_result["status"].status == QueryStatus.UNKNOWN
            }
            if not unknown_sites:
                break
            retry_attempt += 1
            print(
                f"\n[*] Retrying {len(unknown_sites)} site(s) that returned Unknown "
                f"(attempt {retry_attempt}/{args.retry})..."
            )
            retry_results = sherlock(
                username,
                unknown_sites,
                query_notify,
                dump_response=args.dump_response,
                proxy=args.proxy,
                timeout=args.timeout,
                verify=False,
            )
            results.update(retry_results)

        if args.retry and args.verify:
            claimed = [
                (social_network, site_data[social_network])
                for social_network, site_result in results.items()
                if site_result["status"].status == QueryStatus.CLAIMED
            ]
            if claimed:
                query_notify.verify_start(len(claimed))
                verify_claims(claimed, query_notify, proxy=args.proxy, timeout=args.timeout)
                query_notify.verify_finish()

        if args.output_txt:
            result_file = output_path(username, "txt")
            with open(result_file, "w", encoding="utf-8") as file:
                exists_counter = 0
                for website_name in results:
                    dictionary = results[website_name]
                    if dictionary.get("status").status == QueryStatus.CLAIMED:
                        exists_counter += 1
                        file.write(dictionary["url_user"] + "\n")
                file.write(f"Total Websites Username Detected On : {exists_counter}\n")

        if args.export_json:
            result_file = args.export_json if len(all_usernames) == 1 else f"{username}.{args.export_json}"
            records = []
            for site, dictionary in results.items():
                status = dictionary["status"]
                if args.print_found and not args.print_all and status.status != QueryStatus.CLAIMED:
                    continue
                records.append({
                    "username": username,
                    "site": site,
                    "status": str(status.status),
                    "confidence": status.confidence,
                    "url_main": dictionary["url_main"],
                    "url_user": dictionary["url_user"],
                    "http_status": dictionary["http_status"],
                    "query_time_s": status.query_time,
                    "context": status.context,
                })
            with open(result_file, "w", encoding="utf-8") as jf:
                json.dump({"username": username, "results": records}, jf, indent=2)

        if args.csv:
            result_file = output_path(username, "csv")
            with open(result_file, "w", newline="", encoding="utf-8") as csv_report:
                writer = csv.writer(csv_report)
                writer.writerow(
                    [
                        "username",
                        "name",
                        "url_main",
                        "url_user",
                        "exists",
                        "confidence",
                        "http_status",
                        "response_time_s",
                    ]
                )
                for site in results:
                    if (
                        args.print_found
                        and not args.print_all
                        and results[site]["status"].status != QueryStatus.CLAIMED
                    ):
                        continue

                    response_time_s = results[site]["status"].query_time
                    if response_time_s is None:
                        response_time_s = ""
                    writer.writerow(
                        [
                            username,
                            site,
                            results[site]["url_main"],
                            results[site]["url_user"],
                            str(results[site]["status"].status),
                            results[site]["status"].confidence or "",
                            results[site]["http_status"],
                            response_time_s,
                        ]
                    )
        if args.markdown:
            result_file = output_path(username, "md")
            rows = []
            for site in results:
                if (
                    args.print_found
                    and not args.print_all
                    and results[site]["status"].status != QueryStatus.CLAIMED
                ):
                    continue
                status = results[site]["status"]
                status_text = str(status.status)
                if status.confidence == "low":
                    status_text += " ⚠️ low confidence"
                url = results[site]["url_user"] if status.status == QueryStatus.CLAIMED else ""
                rows.append((site, status_text, url))
            with open(result_file, "w", encoding="utf-8") as md_report:
                md_report.write(f"# Sherlock results for `{username}`\n\n")
                md_report.write("| Site | Status | URL |\n")
                md_report.write("| --- | --- | --- |\n")
                for site, status_text, url in rows:
                    link = f"[{url}]({url})" if url else ""
                    md_report.write(f"| {site} | {status_text} | {link} |\n")
        if args.xlsx:
            usernames = []
            names = []
            url_main = []
            url_user = []
            exists = []
            confidence = []
            http_status = []
            response_time_s = []

            for site in results:
                if (
                    args.print_found
                    and not args.print_all
                    and results[site]["status"].status != QueryStatus.CLAIMED
                ):
                    continue

                if response_time_s is None:
                    response_time_s.append("")
                else:
                    response_time_s.append(results[site]["status"].query_time)
                usernames.append(username)
                names.append(site)
                url_main.append(results[site]["url_main"])
                url_user.append(results[site]["url_user"])
                exists.append(str(results[site]["status"].status))
                confidence.append(results[site]["status"].confidence or "")
                http_status.append(results[site]["http_status"])

            DataFrame = pd.DataFrame(
                {
                    "username": usernames,
                    "name": names,
                    "url_main": [f'=HYPERLINK(\"{u}\")' for u in url_main],
                    "url_user": [f'=HYPERLINK(\"{u}\")' for u in url_user],
                    "exists": exists,
                    "confidence": confidence,
                    "http_status": http_status,
                    "response_time_s": response_time_s,
                }
            )
            DataFrame.to_excel(output_path(username, "xlsx"), sheet_name="sheet1", index=False)

        print()
    query_notify.finish()

    if query_notify.unreliable_run():
        # Every check in this run errored out before it could determine
        # anything -- that is not the same thing as a clean "not found", so
        # don't exit 0 and let a script mistake this for a real result.
        sys.exit(2)


if __name__ == "__main__":
    main()
