use socket_resolver::{SeatAddresses, SeatFile};

#[test]
fn seat_file_maps_names_and_skips_bad_lines() {
    let f =
        SeatFile::parse("# seats\nmain 100.64.0.9 fd7a::9\n\nlaptop not-an-ip\nasus 100.64.0.11\n");
    assert_eq!(<SeatFile as SeatAddresses>::addresses(&f, "main").len(), 2);
    assert_eq!(
        <SeatFile as SeatAddresses>::addresses(&f, "laptop"),
        Vec::<std::net::IpAddr>::new()
    );
    assert_eq!(
        <SeatFile as SeatAddresses>::addresses(&f, "asus"),
        vec!["100.64.0.11".parse::<std::net::IpAddr>().expect("ip")]
    );
    assert_eq!(
        <SeatFile as SeatAddresses>::addresses(&f, "nope"),
        Vec::<std::net::IpAddr>::new()
    );
}

#[test]
fn seat_for_maps_an_address_back_to_its_seat() {
    let f = SeatFile::parse("main 100.64.0.9 fd7a::9\nasus 100.64.0.11\n");
    let ip = |s: &str| s.parse::<std::net::IpAddr>().expect("ip");
    assert_eq!(
        <SeatFile as SeatAddresses>::seat_for(&f, ip("fd7a::9")),
        Some("main".to_owned())
    );
    assert_eq!(
        <SeatFile as SeatAddresses>::seat_for(&f, ip("100.64.0.11")),
        Some("asus".to_owned())
    );
    assert_eq!(
        <SeatFile as SeatAddresses>::seat_for(&f, ip("100.64.0.12")),
        None
    );
}
