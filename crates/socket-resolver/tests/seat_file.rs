use socket_resolver::{SeatAddresses, SeatFile};

#[test]
fn seat_file_maps_names_and_skips_bad_lines() {
    let f =
        SeatFile::parse("# seats\nmain 100.64.0.9 fd7a::9\n\nlaptop not-an-ip\nasus 100.64.0.11\n");
    assert_eq!(f.addresses("main").len(), 2);
    assert_eq!(f.addresses("laptop"), Vec::<std::net::IpAddr>::new());
    assert_eq!(
        f.addresses("asus"),
        vec!["100.64.0.11".parse::<std::net::IpAddr>().expect("ip")]
    );
    assert_eq!(f.addresses("nope"), Vec::<std::net::IpAddr>::new());
}
