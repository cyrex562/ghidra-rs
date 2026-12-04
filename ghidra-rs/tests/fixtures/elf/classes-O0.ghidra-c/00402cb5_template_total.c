
/* template_total(int) */

int template_total(int param_1)

{
  int iVar1;
  long lVar2;
  
  iVar1 = apply_n<template_total(int)::_lambda(int)_1_>(param_1 + 3,param_1 * 2);
  iVar1 = clamp_to<int>(iVar1,5,0x3c);
  lVar2 = clamp_to<long>((long)param_1 * 100,0x32,0xfa);
  return (int)lVar2 + iVar1;
}

