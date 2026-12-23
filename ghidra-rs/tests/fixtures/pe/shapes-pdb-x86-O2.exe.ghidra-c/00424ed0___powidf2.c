
double __cdecl __powidf2(double param_1,int param_2)

{
  uint uVar1;
  double dVar2;
  
  dVar2 = param_1;
  if ((param_2 & 1U) == 0) {
    dVar2 = 1.0;
  }
  if (2 < param_2 + 1U) {
    uVar1 = param_2;
    do {
      param_1 = param_1 * param_1;
      uVar1 = (int)uVar1 / 2;
      if ((uVar1 & 1) != 0) {
        dVar2 = dVar2 * param_1;
      }
    } while (2 < uVar1 + 1);
  }
  if (param_2 < 0) {
    dVar2 = 1.0 / dVar2;
  }
  return dVar2;
}

