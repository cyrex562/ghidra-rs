
double __cdecl __extendsfdf2(float param_1)

{
  float fVar1;
  uint uVar2;
  uint uVar3;
  byte bVar4;
  uint uVar5;
  uint in_EDX;
  int iVar6;
  
  fVar1 = ABS(param_1);
  if ((int)fVar1 - 0x800000U < 0x7f000000) {
    uVar5 = (int)param_1 << 0x1d;
    uVar2 = ((uint)fVar1 >> 3) + 0x38000000;
  }
  else if ((uint)fVar1 < 0x7f800000) {
    if (fVar1 == 0.0) {
      uVar5 = 0;
      uVar2 = 0;
    }
    else {
      uVar5 = 0x1f;
      if (fVar1 != 0.0) {
        for (; (uint)fVar1 >> uVar5 == 0; uVar5 = uVar5 - 1) {
        }
      }
      bVar4 = (char)(uVar5 ^ 0x1f) + 0x15;
      in_EDX = (uVar5 ^ 0x1f) + 0x38 & 0x3f;
      uVar3 = (int)fVar1 << (bVar4 & 0x1f);
      uVar5 = uVar3;
      uVar2 = 0 << (bVar4 & 0x1f) | (uint)fVar1 >> 0x20 - (bVar4 & 0x1f);
      if ((bVar4 & 0x20) != 0) {
        uVar5 = 0;
        uVar2 = uVar3;
      }
      uVar2 = (0x381 - in_EDX) * 0x100000 | uVar2 ^ 0x100000;
    }
  }
  else {
    uVar5 = (int)param_1 << 0x1d;
    uVar2 = (uint)fVar1 >> 3 | 0x7ff00000;
  }
  iVar6 = movmskps(in_EDX,ZEXT416((uint)param_1));
  return (double)CONCAT44(iVar6 << 0x1f | uVar2,uVar5);
}

