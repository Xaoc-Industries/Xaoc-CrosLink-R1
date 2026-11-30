
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha512};

pub const LABEL: &[u8] = b"QNyx/v1/enroll-proof";

fn mac(secret: &[u8], board_id: &str, agent_pk: &[u8], controller_pk: &[u8]) -> Hmac<Sha512> {
    let mut m = <Hmac<Sha512> as Mac>::new_from_slice(secret).expect("HMAC accepts any key length");
    m.update(LABEL);
    m.update(&(board_id.len() as u32).to_be_bytes());
    m.update(board_id.as_bytes());
    m.update(&Sha512::digest(agent_pk));
    m.update(&Sha512::digest(controller_pk));
    m
}

pub fn proof(secret: &[u8], board_id: &str, agent_pk: &[u8], controller_pk: &[u8]) -> [u8; 64] {
    mac(secret, board_id, agent_pk, controller_pk).finalize().into_bytes().into()
}

pub fn verify(secret: &[u8], board_id: &str, agent_pk: &[u8], controller_pk: &[u8], proof_hex: &str) -> bool {
    match hex::decode(proof_hex.trim()) {
        Ok(p) if p.len() == 64 => mac(secret, board_id, agent_pk, controller_pk).verify_slice(&p).is_ok(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_binds_secret_board_and_both_keys() {
        let (s, a, c) = ([1u8; 32], vec![2u8; 2592], vec![3u8; 2592]);
        let p = hex::encode(proof(&s, "board-1", &a, &c));
        assert!(verify(&s, "board-1", &a, &c, &p));
        assert!(!verify(&[9u8; 32], "board-1", &a, &c, &p), "other secret");
        assert!(!verify(&s, "board-2", &a, &c, &p), "other board");
        assert!(!verify(&s, "board-1", &[4u8; 2592], &c, &p), "substituted agent key");
        assert!(!verify(&s, "board-1", &a, &[4u8; 2592], &p), "other controller");
        assert!(!verify(&s, "board-1", &a, &c, "zz"), "garbage");
        assert!(!verify(&s, "board-1", &a, &c, &p[..64]), "truncated");
    }

    #[test]
    fn known_answer() {
        let p = hex::encode(proof(&[0x11; 32], "00000000-0000-0000-0000-000000000000", &[0x22; 2592], &[0x33; 2592]));
        assert_eq!(p, KAT);
    }

    pub const KAT: &str = "89c2eac9a42ab8c31b88ea2a27fc37536b55a452d5cddb8902875f7db671ee0829a3ad6c3345dd224cdf844f68e231f0a3ac3706e1b2b6c1d4ca1df3ec9ea976";
}
