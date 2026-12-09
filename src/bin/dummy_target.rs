//! Um processo alvo simples (dummy) para testes de integração do bsdconqueror.
//! Mantém valores conhecidos na memória (ex: 123456789 num i32) para que
//! o scanner possa encontrá-los e modificá-los.

use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;
use std::time::Duration;

static TARGET_VALUE: AtomicI32 = AtomicI32::new(123456789);

fn main() {
    println!("DUMMY_TARGET_PID={}", std::process::id());

    // Atualiza periodicamente ou mantém o valor acessível
    loop {
        let val = TARGET_VALUE.load(Ordering::SeqCst);
        // Evita que o compilador otimize a variável eliminando-la
        std::hint::black_box(val);
        thread::sleep(Duration::from_millis(100));
    }
}
