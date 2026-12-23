
double __cdecl __extendhfdf2(float2 param_1)

{
  ushort uVar1;
  uint uVar2;
  uint uVar3;
  byte bVar4;
  ushort uVar5;
  uint uVar6;
  uint uVar7;
  
  uVar2 = (ushort)param_1 & 0x7fff;
  if ((uVar2 - 0x400 & 0xffff) < 0x7800) {
    uVar6 = 0;
    uVar2 = uVar2 * 0x400 + 0x3f000000;
  }
  else if (uVar2 < 0x7c00) {
    uVar5 = (ushort)uVar2;
    if (uVar5 == 0) {
      uVar6 = 0;
      uVar2 = 0;
    }
    else {
      uVar1 = 0xf;
      if (uVar5 != 0) {
        for (; uVar5 >> uVar1 == 0; uVar1 = uVar1 - 1) {
        }
      }
      uVar7 = (uVar1 ^ 0xf) + 0x1b & 0x1f;
      bVar4 = (char)uVar7 + 0x2a;
      uVar3 = uVar2 << (bVar4 & 0x1f);
      uVar6 = uVar3;
      uVar2 = 0 << (bVar4 & 0x1f) | uVar2 >> 0x20 - (bVar4 & 0x1f);
      if ((bVar4 & 0x20) != 0) {
        uVar6 = 0;
        uVar2 = uVar3;
      }
      uVar2 = (0x3f1 - uVar7) * 0x100000 | uVar2 ^ 0x100000;
    }
  }
  else {
    uVar6 = 0;
    uVar2 = uVar2 << 10 | 0x7ff00000;
  }
  return (double)CONCAT44(((ushort)param_1 & 0x8000) << 0x10 | uVar2,uVar6);
}

