# rillane-net

`rillane-net` reads Linux default routes and resolves the effective route to an
IPv4 or IPv6 destination. It uses iproute2's `ip` executable with JSON support.
It needs no proxy runtime, elevated privileges or network probes. The executable
is selected through the caller's `PATH`. Applications should keep that environment
trusted, particularly if they run with elevated privileges.

```rust
use rillane_net::{default_routes, lookup_route, AddressFamily};
use std::net::{IpAddr, Ipv4Addr};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for route in default_routes(AddressFamily::Ipv4)? {
        for hop in route.next_hops {
            println!("{} via {:?}", hop.interface, hop.gateway);
        }
    }

    let route = lookup_route(IpAddr::V4(Ipv4Addr::LOCALHOST))?;
    println!("{} uses {}", route.destination, route.next_hop.interface);
    Ok(())
}
```

The default route list includes all visible routing tables in the caller's
network namespace. It preserves multiple routes and multiple next hops as
reported by Linux. An on-link route has an output interface and no gateway.
The order of the list carries no preference across routing tables. A
destination lookup uses the kernel's outbound routing decision for the calling
process and destination, with no source, mark, transport, or interface
overrides. It does not send a packet or test reachability. Kernel rejections, including an unreachable destination, are
reported as `IpFailed` with iproute2's reason. `NoRoute` means iproute2 returned
no effective route in a successful response. Routes and nexthop objects may be
read separately, so concurrent changes can produce a missing-object error.

On platforms other than Linux the functions return `UnsupportedPlatform`.
See the [ip-route manual](https://man7.org/linux/man-pages/man8/ip-route.8.html)
for the kernel lookup semantics.
