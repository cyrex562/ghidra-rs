//! Tests of the transform machinery and the flows of `subflow.cc`.
//!
//! The C++ has no unit tests of these classes (they are exercised through the whole decompiler), so
//! every test builds a function by hand on the toy machine of the prototype tests, runs a trace
//! and, where the trace succeeds, the transform, then states the rewrite the C++ source prescribes.
//! The integrity of the op/varnode graph is verified after each edit, and a failed trace is checked to
//! leave the function untouched.

mod datatype;
mod fx;
mod lanes;
mod manager;
mod split;
mod subfloat;
mod subvariable;
