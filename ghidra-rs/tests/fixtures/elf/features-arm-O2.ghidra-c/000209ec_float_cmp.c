
undefined4 float_cmp(void)

{
  undefined4 uVar1;
  double in_d0;
  double in_d1;
  
  uVar1 = 0xffffffff;
  if (in_d1 <= in_d0) {
    if (in_d1 < in_d0) {
      return 1;
    }
    uVar1 = 2;
    if (in_d0 == in_d1) {
      uVar1 = 0;
    }
  }
  return uVar1;
}

