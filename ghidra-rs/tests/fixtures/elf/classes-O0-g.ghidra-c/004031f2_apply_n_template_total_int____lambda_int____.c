
/* DWARF original name: apply_n<template_total(int)::<lambda(int)> > */

int apply_n<template_total(int)::<lambda(int)>_>(int n,anon_struct_4_1_48a92fd7 f)

{
  int iVar1;
  anon_struct_4_1_48a92fd7 f_local;
  int n_local;
  int acc;
  int i;
  
  acc = 0;
  f_local.__bias = f.__bias;
  for (i = 0; i < n; i = i + 1) {
    iVar1 = template_total::anon_struct_4_1_48a92fd7::operator()(&f_local,i);
    acc = acc + iVar1;
  }
  return acc;
}

