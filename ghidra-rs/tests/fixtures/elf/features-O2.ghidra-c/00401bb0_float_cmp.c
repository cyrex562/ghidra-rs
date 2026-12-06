
int float_cmp(double param_1,double param_2)

{
  uint uVar1;
  int iVar2;
  
  if (param_1 < param_2) {
    iVar2 = -1;
  }
  else {
    iVar2 = 1;
    if (param_1 <= param_2) {
      uVar1 = 1;
      if (param_1 == param_2) {
        uVar1 = (uint)(NAN(param_1) || NAN(param_2));
      }
      return uVar1 * 2;
    }
  }
  return iVar2;
}

