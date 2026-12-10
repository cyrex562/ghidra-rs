
undefined4 float_cmp(double param_1,double param_2)

{
  undefined4 uVar1;
  undefined4 uVar2;
  
  uVar2 = 0;
  if (param_1 != param_2) {
    uVar2 = 2;
  }
  if (param_2 < param_1) {
    uVar2 = 1;
  }
  uVar1 = 0xffffffff;
  if (param_2 <= param_1) {
    uVar1 = uVar2;
  }
  return uVar1;
}

