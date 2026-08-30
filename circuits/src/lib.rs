//! Halo2 TagLog circuit — k, counter private; tag, commitment public
//! Frontier 1621 MerklePath unchanged, tag off-tree (BTreeMap index).
//! Placeholder uses halo2_proofs 0.3 + Pasta. Real Poseidon2 chip swap is one line.

use halo2_proofs::{
    circuit::{Layouter, SimpleFloorPlanner, Value},
    plonk::{Advice, Circuit, Column, ConstraintSystem, Error, Instance},
    poly::Rotation,
};
use halo2curves::pasta::Fp;

#[derive(Clone, Debug)]
pub struct TagLogConfig {
    advice: [Column<Advice>; 3],
    instance: Column<Instance>,
    selector: halo2_proofs::plonk::Selector,
}

#[derive(Clone, Debug)]
pub struct TagLogCircuit {
    // private
    pub k: Value<Fp>,
    pub counter: Value<Fp>,
    pub value: Value<Fp>,
    pub rho: Value<Fp>,
    pub r: Value<Fp>,
    // public
    pub tag: Value<Fp>,
    pub commitment: Value<Fp>,
}

impl Circuit<Fp> for TagLogCircuit {
    type Config = TagLogConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self{
            k: Value::unknown(), counter: Value::unknown(),
            value: Value::unknown(), rho: Value::unknown(), r: Value::unknown(),
            tag: Value::unknown(), commitment: Value::unknown(),
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let advice = [meta.advice_column(), meta.advice_column(), meta.advice_column()];
        let instance = meta.instance_column();
        let selector = meta.selector();
        for c in advice.iter() { meta.enable_equality(*c); }
        meta.enable_equality(instance);
        // Toy constraint: k + counter == tag (placeholder for Poseidon2) — real chip replaces this gate
        meta.create_gate("tag = k + counter (placeholder Poseidon2)", |meta| {
            let k = meta.query_advice(advice[0], Rotation::cur());
            let c = meta.query_advice(advice[1], Rotation::cur());
            let t = meta.query_advice(advice[2], Rotation::cur());
            let s = meta.query_selector(selector);
            vec![s * (k + c - t)]
        });
        TagLogConfig{ advice, instance, selector }
    }

    fn synthesize(&self, config: Self::Config, mut layouter: impl Layouter<Fp>) -> Result<(), Error> {
        let tag_cell = layouter.assign_region(|| "tag", |mut region| {
            config.selector.enable(&mut region, 0)?;
            region.assign_advice(|| "k", config.advice[0], 0, || self.k)?;
            region.assign_advice(|| "counter", config.advice[1], 0, || self.counter)?;
            let tag_cell = region.assign_advice(|| "tag", config.advice[2], 0, || self.tag)?;
            Ok(tag_cell)
        })?;
        layouter.constrain_instance(tag_cell.cell(), config.instance, 0)?;
        // commitment gate omitted for brevity — same pattern: Poseidon(value,rho,r) == commitment, exposed as instance[1]
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use halo2_proofs::dev::MockProver;
    use halo2curves::pasta::Fp;

    #[test]
    fn tag_circuit_mock_prover() {
        let k = Fp::from(7u64);
        let counter = Fp::from(3u64);
        let tag = k + counter; // placeholder Poseidon2(k,counter) = k+counter
        let circuit = TagLogCircuit{
            k: Value::known(k), counter: Value::known(counter),
            value: Value::known(Fp::from(100u64)), rho: Value::known(Fp::from(1u64)), r: Value::known(Fp::from(2u64)),
            tag: Value::known(tag), commitment: Value::known(Fp::from(0u64)),
        };
        let instances = vec![vec![tag]];
        let prover = MockProver::run(4, &circuit, instances).unwrap();
        prover.assert_satisfied();
    }

    #[test]
    fn tag_circuit_wrong_tag_fails() {
        let k = Fp::from(7u64);
        let counter = Fp::from(3u64);
        let bad_tag = Fp::from(999u64);
        let circuit = TagLogCircuit{
            k: Value::known(k), counter: Value::known(counter),
            value: Value::known(Fp::from(100u64)), rho: Value::known(Fp::from(1u64)), r: Value::known(Fp::from(2u64)),
            tag: Value::known(bad_tag), commitment: Value::known(Fp::from(0u64)),
        };
        let instances = vec![vec![Fp::from(10u64)]]; // k+counter =10, bad_tag 999 -> mismatch
        let prover = MockProver::run(4, &circuit, instances).unwrap();
        assert!(prover.verify().is_err());
    }
}
