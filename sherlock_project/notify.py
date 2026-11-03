"""Sherlock Notify Module

This module defines the objects for notifying the caller about the
results of queries.
"""
from sherlock_project.result import QueryStatus
from colorama import Fore, Style
import webbrowser

# Global variable to count the number of results.
globvar = 0


class QueryNotify:
    """Query Notify Object.

    Base class that describes methods available to notify the results of
    a query.
    It is intended that other classes inherit from this base class and
    override the methods to implement specific functionality.
    """

    def __init__(self, result=None):
        """Create Query Notify Object.

        Contains information about a specific method of notifying the results
        of a query.

        Keyword Arguments:
        self                   -- This object.
        result                 -- Object of type QueryResult() containing
                                  results for this query.

        Return Value:
        Nothing.
        """

        self.result = result


    def start(self, message=None):
        """Notify Start.

        Notify method for start of query.  This method will be called before
        any queries are performed.  This method will typically be
        overridden by higher level classes that will inherit from it.

        Keyword Arguments:
        self                   -- This object.
        message                -- Object that is used to give context to start
                                  of query.
                                  Default is None.

        Return Value:
        Nothing.
        """


    def update(self, result):
        """Notify Update.

        Notify method for query result.  This method will typically be
        overridden by higher level classes that will inherit from it.

        Keyword Arguments:
        self                   -- This object.
        result                 -- Object of type QueryResult() containing
                                  results for this query.

        Return Value:
        Nothing.
        """

        self.result = result


    def finish(self, message=None):
        """Notify Finish.

        Notify method for finish of query.  This method will be called after
        all queries have been performed.  This method will typically be
        overridden by higher level classes that will inherit from it.

        Keyword Arguments:
        self                   -- This object.
        message                -- Object that is used to give context to start
                                  of query.
                                  Default is None.

        Return Value:
        Nothing.
        """


    def verify_start(self, count):
        """Notify Verify Start.

        Called once, before the canary-verification pass begins (only when
        --verify was requested and at least one result came back CLAIMED).

        Keyword Arguments:
        self                   -- This object.
        count                   -- Number of CLAIMED results about to be
                                   re-checked.

        Return Value:
        Nothing.
        """


    def verify_update(self, result):
        """Notify Verify Update.

        Called once per site after its canary probe has been classified, so
        a caller can report sites whose confidence was downgraded.

        Keyword Arguments:
        self                   -- This object.
        result                  -- QueryResult(), with .confidence now set.

        Return Value:
        Nothing.
        """


    def verify_finish(self):
        """Notify Verify Finish.

        Called once after every CLAIMED result has been re-checked.

        Keyword Arguments:
        self                   -- This object.

        Return Value:
        Nothing.
        """


    def __str__(self):
        """Convert Object To String.

        Keyword Arguments:
        self                   -- This object.

        Return Value:
        Nicely formatted string to get information about this object.
        """
        return str(self.result)


class QueryNotifyPrint(QueryNotify):
    """Query Notify Print Object.

    Query notify class that prints results.
    """

    def __init__(self, result=None, verbose=False, print_all=False, browse=False):
        """Create Query Notify Print Object.

        Contains information about a specific method of notifying the results
        of a query.

        Keyword Arguments:
        self                   -- This object.
        result                 -- Object of type QueryResult() containing
                                  results for this query.
        verbose                -- Boolean indicating whether to give verbose output.
        print_all              -- Boolean indicating whether to only print all sites, including not found.
        browse                 -- Boolean indicating whether to open found sites in a web browser.

        Return Value:
        Nothing.
        """

        super().__init__(result)
        self.verbose = verbose
        self.print_all = print_all
        self.browse = browse
        # Per-run counters, used to tell a genuinely clean "nothing found" run
        # apart from a run where every single request failed (dead proxy, no
        # network, etc) but still prints "0 results" and exits 0 either way.
        self.claimed_count = 0
        self.unknown_count = 0
        self.checked_count = 0


    def start(self, message):
        """Notify Start.

        Will print the title to the standard output.

        Keyword Arguments:
        self                   -- This object.
        message                -- String containing username that the series
                                  of queries are about.

        Return Value:
        Nothing.
        """

        title = "Checking username"

        print(Style.BRIGHT + Fore.GREEN + "[" +
              Fore.YELLOW + "*" +
              Fore.GREEN + f"] {title}" +
              Fore.WHITE + f" {message}" +
              Fore.GREEN + " on:")
        # An empty line between first line and the result(more clear output)
        print('\r')


    def countResults(self):
        """This function counts the number of results. Every time the function is called,
        the number of results is increasing.

        Keyword Arguments:
        self                   -- This object.

        Return Value:
        The number of results by the time we call the function.
        """
        global globvar
        globvar += 1
        return globvar

    def update(self, result):
        """Notify Update.

        Will print the query result to the standard output.

        Keyword Arguments:
        self                   -- This object.
        result                 -- Object of type QueryResult() containing
                                  results for this query.

        Return Value:
        Nothing.
        """
        self.result = result
        self.checked_count += 1
        if result.status == QueryStatus.UNKNOWN:
            self.unknown_count += 1

        response_time_text = ""
        if self.result.query_time is not None and self.verbose is True:
            response_time_text = f" [{round(self.result.query_time * 1000)}ms]"

        # Output to the terminal is desired.
        if result.status == QueryStatus.CLAIMED:
            self.claimed_count += 1
            self.countResults()
            print(Style.BRIGHT + Fore.WHITE + "[" +
                  Fore.GREEN + "+" +
                  Fore.WHITE + "]" +
                  response_time_text +
                  Fore.GREEN +
                  f" {self.result.site_name}: " +
                  Style.RESET_ALL +
                  f"{self.result.site_url_user}")
            if self.browse:
                webbrowser.open(self.result.site_url_user, 2)

        elif result.status == QueryStatus.AVAILABLE:
            if self.print_all:
                print(Style.BRIGHT + Fore.WHITE + "[" +
                      Fore.RED + "-" +
                      Fore.WHITE + "]" +
                      response_time_text +
                      Fore.GREEN + f" {self.result.site_name}:" +
                      Fore.YELLOW + " Not Found!")

        elif result.status == QueryStatus.UNKNOWN:
            if self.print_all:
                print(Style.BRIGHT + Fore.WHITE + "[" +
                      Fore.RED + "-" +
                      Fore.WHITE + "]" +
                      Fore.GREEN + f" {self.result.site_name}:" +
                      Fore.RED + f" {self.result.context}" +
                      Fore.YELLOW + " ")

        elif result.status == QueryStatus.ILLEGAL:
            if self.print_all:
                msg = "Illegal Username Format For This Site!"
                print(Style.BRIGHT + Fore.WHITE + "[" +
                      Fore.RED + "-" +
                      Fore.WHITE + "]" +
                      Fore.GREEN + f" {self.result.site_name}:" +
                      Fore.YELLOW + f" {msg}")

        elif result.status == QueryStatus.WAF:
            if self.print_all:
                print(Style.BRIGHT + Fore.WHITE + "[" +
                      Fore.RED + "-" +
                      Fore.WHITE + "]" +
                      Fore.GREEN + f" {self.result.site_name}:" +
                      Fore.RED + " Blocked by bot detection" +
                      Fore.YELLOW + " (proxy may help)")

        else:
            # It should be impossible to ever get here...
            raise ValueError(
                f"Unknown Query Status '{result.status}' for site '{self.result.site_name}'"
            )


    def verify_start(self, count):
        """Notify Verify Start. See QueryNotify.verify_start()."""
        print(Style.BRIGHT + Fore.GREEN + "[" +
              Fore.YELLOW + "*" +
              Fore.GREEN + "] Verifying" +
              Fore.WHITE + f" {count} " +
              Fore.GREEN + "claimed result(s) against a canary username...")

    def verify_update(self, result):
        """Notify Verify Update. See QueryNotify.verify_update()."""
        if result.confidence == "low":
            print(Style.BRIGHT + Fore.WHITE + "[" +
                  Fore.YELLOW + "!" +
                  Fore.WHITE + "]" +
                  Fore.GREEN + f" {result.site_name}:" +
                  Fore.YELLOW + " likely false positive" +
                  Fore.WHITE + " (a random, unregistered username also came back \"claimed\" here)")

    def verify_finish(self):
        """Notify Verify Finish. See QueryNotify.verify_finish()."""
        print('\r')

    def unreliable_run(self):
        """Was This Run Unreliable?

        True when every single site check in this run came back UNKNOWN
        (request errors, timeouts, a dead proxy, no network, ...). A run
        like that previously printed "Search completed with 0 results",
        identical to a real, successful search that genuinely found nothing.

        Return Value:
        Boolean: True if the run has at least one checked site and every
        one of them errored out.
        """
        return self.checked_count > 0 and self.unknown_count == self.checked_count


    def finish(self, message="The processing has been finished."):
        """Notify Finish.
        Will print the last line to the standard output.
        Keyword Arguments:
        self                   -- This object.
        message                -- The 2 last phrases.
        Return Value:
        Nothing.
        """
        NumberOfResults = self.countResults() - 1

        if self.unreliable_run():
            print(Style.BRIGHT + Fore.RED + "[" +
                  Fore.YELLOW + "!" +
                  Fore.RED + "] Every site check failed" +
                  Fore.WHITE + f" ({self.checked_count}/{self.checked_count})" +
                  Fore.RED + " -- this is not a clean \"not found\" result, something" +
                  " is blocking the requests themselves (proxy, network, rate limit).")
            print(Style.BRIGHT + Fore.RED + "[" +
                  Fore.YELLOW + "!" +
                  Fore.RED + "] Re-run with --verbose to see the error for each site, " +
                  "or without --proxy to rule that out.")

        print(Style.BRIGHT + Fore.GREEN + "[" +
              Fore.YELLOW + "*" +
              Fore.GREEN + "] Search completed with" +
              Fore.WHITE + f" {NumberOfResults} " +
              Fore.GREEN + "results" + Style.RESET_ALL
              )

        print("\nGo deeper than a username. Explore public profiles and export your findings.")
        print("Try OSINTSearch: \033]8;;https://osintsearch.org/go/sherlock\033\\https://osintsearch.org\033]8;;\033\\")

    def __str__(self):
        """Convert Object To String.

        Keyword Arguments:
        self                   -- This object.

        Return Value:
        Nicely formatted string to get information about this object.
        """
        return str(self.result)
