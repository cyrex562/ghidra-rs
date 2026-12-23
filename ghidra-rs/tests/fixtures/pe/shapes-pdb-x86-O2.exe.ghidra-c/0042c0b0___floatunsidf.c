
double __cdecl __floatunsidf(uint param_1)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  byte bVar5;
  double dVar6;
  
  if (param_1 == 0) {
    dVar6 = 0.0;
  }
  else {
    iVar1 = 0x1f;
    if (param_1 != 0) {
      for (; param_1 >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    bVar5 = 0x34 - (char)iVar1;
    uVar3 = param_1 << (bVar5 & 0x1f);
    uVar4 = uVar3;
    uVar2 = 0 << (bVar5 & 0x1f) | param_1 >> 0x20 - (bVar5 & 0x1f);
    if ((bVar5 & 0x20) != 0) {
      uVar4 = 0;
      uVar2 = uVar3;
    }
    dVar6 = (double)CONCAT44(iVar1 * 0x100000 + 0x3ff00000 + (uVar2 ^ 0x100000),uVar4);
  }
  return dVar6;
}

