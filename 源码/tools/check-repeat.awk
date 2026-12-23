# Successful protocol stages require a measurable interval in nanoseconds.
BEGIN {
    FS=","
    max_exact=9007199254740991  # exact integer nanoseconds in both awk and double
    header="trial,dual,setup_ns,reg_begin,reg_bind,reg_response,reg_verify,auth_begin,auth_bind,auth_response,auth_verify,reg_T,reg_S,auth_T,auth_S"
}
function fail() {
    print "Invalid benchmark record at line " NR
    bad=1
    exit 1
}
NR==1 { if ($0!=header) fail(); next }
{
    if (NF!=15 || $1 !~ /^[0-9]+$/ || $1>=1000 || $2 !~ /^[01]$/ || seen[$1+0,$2]++) fail()
    for (i=3; i<=15; i++) if ($i !~ /^[0-9]+$/ || $i+0<=0 || $i+0>max_exact) fail()
    # The token is timed within binding and response, the server within
    # challenge and verification. These times must not be added twice.
    if ($12>$5+$6 || $13>$4+$7 || $14>$9+$10 || $15>$8+$11) fail()
    count[$2]++
}
END { if (bad || count[0]!=1000 || count[1]!=1000 || NR!=2001) exit 1 }
