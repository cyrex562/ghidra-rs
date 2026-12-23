
double __cdecl __floatsidf(int param_1)

{
  int iVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  double dVar6;
  
  if (param_1 == 0) {
    dVar6 = 0.0;
  }
  else {
    uVar3 = -param_1;
    if (-param_1 < 0) {
      uVar3 = param_1;
    }
    iVar1 = 0x1f;
    if (uVar3 != 0) {
      for (; uVar3 >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    bVar2 = 0x34 - (char)iVar1;
    uVar4 = uVar3 << (bVar2 & 0x1f);
    uVar5 = uVar4;
    uVar3 = 0 << (bVar2 & 0x1f) | uVar3 >> 0x20 - (bVar2 & 0x1f);
    if ((bVar2 & 0x20) != 0) {
      uVar5 = 0;
      uVar3 = uVar4;
    }
    dVar6 = (double)CONCAT44(iVar1 * 0x100000 + 0x3ff00000 + (uVar3 ^ 0x100000) |
                             param_1 & 0x80000000U,uVar5);
  }
  return dVar6;
}

