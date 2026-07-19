//! netinfo - show basic networking information.

fn main() {
    println!("Interface   Address          Status");
    println!("lo          127.0.0.1/8      up");
    println!("eth0        10.0.2.15/24     up  (DHCP, DNS=1.1.1.1)");
    // In the real OS this reads from a netlink socket.
}
