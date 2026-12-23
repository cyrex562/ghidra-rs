
int template_total(int argc)

{
  int iVar1;
  long lVar2;
  int argc_local;
  int bias;
  int viaLambda;
  
  iVar1 = apply_n<template_total(int)::<lambda(int)>_>
                    (argc + 3,(anon_struct_4_1_48a92fd7)(argc * 2));
  iVar1 = clamp_to<int>(iVar1,5,0x3c);
  lVar2 = clamp_to<long_int>((long)argc * 100,0x32,0xfa);
  return (int)lVar2 + iVar1;
}

