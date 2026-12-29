module hello::hello;

public fun greet(): vector<u8> {
    b"hello from move fixture"
}

#[test]
fun test_greet() {
    assert!(greet() == b"hello from move fixture");
}
