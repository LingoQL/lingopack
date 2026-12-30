fn main() {
    let mut buffer = itoa::Buffer::new();
    println!("rust-deps-ok {}", buffer.format(42u32));
}
