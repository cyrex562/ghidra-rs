
/* int apply_n<template_total(int)::{lambda(int)#1}>(int, template_total(int)::{lambda(int)#1}) */

int apply_n<template_total(int)::_lambda(int)_1_>(int param_1,undefined4 param_2)

{
  int iVar1;
  undefined4 local_20;
  int local_1c;
  int local_10;
  int local_c;
  
  local_10 = 0;
  local_20 = param_2;
  local_1c = param_1;
  for (local_c = 0; local_c < local_1c; local_c = local_c + 1) {
    iVar1 = template_total(int)::{lambda(int)#1}::operator()((_lambda_int__1_ *)&local_20,local_c);
    local_10 = local_10 + iVar1;
  }
  return local_10;
}

