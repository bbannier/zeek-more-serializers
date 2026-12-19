#![allow(clippy::unwrap_used)]

use std::{pin::Pin, str::FromStr, sync::LazyLock};

use ctor::ctor;
use cxx::UniquePtr;
use proptest::{
    prelude::*,
    test_runner::{Config, TestRunner},
};
use zeek_ffi::{
    Error, IntoOwned, IpNetwork, Subnet, Val, arbitrary_val,
    support::PluginWrapper,
    types::{SetType, Type},
    zeek,
    zeek::TypeTag,
};

// Zeek expects plugins to be constructed on library load time. This function accomplishes that.
#[ctor(unsafe)]
fn init() {
    static PLUGIN: LazyLock<TestPlugin> = LazyLock::new(TestPlugin::new);
    let _ = &*PLUGIN;
}

struct TestPlugin(#[allow(unused)] UniquePtr<PluginWrapper>);

impl TestPlugin {
    fn run_tests() {
        vector();
        vector_of_any();
        subnet();
        check_round_trip();
    }

    fn new() -> Self {
        let mut plugin = PluginWrapper::new(env!("CARGO_PKG_NAME"), "plugin for testing");
        plugin.pin_mut().with_init_pre_execution(Self::run_tests);
        plugin.pin_mut().add_bif_item_function("::sum", sum_bif);

        Self(plugin)
    }
}

fn sum(a: u64, b: u64) -> u64 {
    a + b
}

// FIXME(bbannier): Ideally this would be generated from a macro.
fn sum_bif(_frame: Pin<&mut zeek::detail::Frame>, args: &zeek::Args) -> UniquePtr<zeek::ValPtr> {
    assert_eq!(args.size(), 2, "unexpected number of arguments");

    let Some(a) = args.at(0).val().and_then(|x| Val::try_from(x).ok()) else {
        return UniquePtr::null();
    };
    let Ok(a) = a.try_into() else {
        return UniquePtr::null();
    };

    let Some(b) = args.at(1).val().and_then(|x| Val::try_from(x).ok()) else {
        return UniquePtr::null();
    };
    let Ok(b) = b.try_into() else {
        return UniquePtr::null();
    };

    let ty = zeek::base_type(zeek::TypeTag::TYPE_COUNT);
    let mut builder = zeek_ffi::support::ValBuilder::make(ty);
    if Val::from(sum(a, b)).build(builder.pin_mut()).is_err() {
        return UniquePtr::null();
    }
    builder.pin_mut().finish()
}

fn check_round_trip() {
    let mut runner = TestRunner::new(Config {
        test_name: Some("check_round_trip"),
        source_file: Some(std::file!()),
        ..Config::default()
    });

    let strategy = any::<Type>()
        .prop_flat_map(|ty| arbitrary_val(ty.clone()).prop_map(move |val| (ty.clone(), val)));

    runner
        .run(&strategy, |(ty, x0)| {
            {
                // Check type roundtrip. We ignore list types since Zeek has no list type.
                if !matches!(ty, Type::List(..)) {
                    let x: cxx::UniquePtr<_> = ty.clone().try_into()?;
                    let x1 = x.val().ok_or(Error::ValueUnset)?;
                    let x1: Type = x1.try_into()?;

                    assert_eq!(ty, x1);
                }

                // Check `Type::into_owned`.
                assert_eq!(ty.clone().into_owned(), ty);
            }

            let ty: cxx::UniquePtr<_> = ty
                .clone()
                .try_into()
                .expect("type should be compatible with Zeek");

            // We cannot create Zeek values from naked `None` values.
            assert!(!matches!(&x0, Val::None));

            {
                // Check value roundtrip.
                let mut builder = zeek_ffi::support::ValBuilder::make(&ty);
                x0.build(builder.pin_mut())?;
                let x = builder.pin_mut().finish();
                let x = x.val().ok_or(Error::ValueUnset)?;
                let x1: Val = x.try_into()?;

                assert_eq!(x0, x1);
            }
            Ok(())
        })
        .expect("failed to run tests");

    println!("{runner}");
}

fn vector() {
    let ty: cxx::UniquePtr<_> = Type::Vec(Box::new(Type::Count)).try_into().unwrap();
    assert_eq!(ty.val().unwrap().Tag(), TypeTag::TYPE_VECTOR);

    let val = Val::Vec(vec![Val::Count(42)]);
    let mut builder = zeek_ffi::support::ValBuilder::make(&ty);
    val.build(builder.pin_mut()).unwrap();
    let x0 = builder.pin_mut().finish();
    let x0 = x0.val().unwrap();
    let x1 = x0.try_into().unwrap();
    assert_eq!(val, x1);
}

fn vector_of_any() {
    let any_ty = zeek::base_type(TypeTag::TYPE_ANY);
    let ty = zeek::make_vector_type(any_ty);

    let val = Val::Vec(vec![Val::Count(42), Val::Count(99)]);
    let mut builder = zeek_ffi::support::ValBuilder::make(&ty);
    val.build(builder.pin_mut()).unwrap();
    let x0 = builder.pin_mut().finish();
    let x0 = x0.val().unwrap();
    let x1: Val = x0.try_into().unwrap();
    assert_eq!(val, x1);
}

fn subnet() {
    let ty: cxx::UniquePtr<_> = Type::Set(SetType(vec![Type::Subnet])).try_into().unwrap();

    let i = vec![Val::Subnet(Subnet::new(
        IpNetwork::from_str("::/1").unwrap(),
    ))]
    .into_boxed_slice();

    let val = Val::Set([i].into_iter().collect());
    let mut builder = zeek_ffi::support::ValBuilder::make(&ty);
    val.build(builder.pin_mut()).unwrap();
    let x0 = builder.pin_mut().finish();
    let x1: Val = x0.val().unwrap().try_into().unwrap();
    assert_eq!(val, x1);
}
