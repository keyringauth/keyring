// laravel::db::migrations! reads the directory at compile time, and Cargo
// can't see a new file in it without this.
fn main() {
    println!("cargo::rerun-if-changed=database/migrations");
}
