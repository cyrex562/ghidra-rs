
long64 __cdecl __fixsfdi(float param_1)

{
  uint uVar1;
  char cVar2;
  byte bVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  
  uVar5 = (uint)param_1 >> 0x17 & 0xff;
  uVar1 = 0;
  uVar4 = 0;
  if (0x7e < uVar5) {
    if (uVar5 - 0xbe < 0xffffffc1) {
      uVar1 = 0;
      if (-1 < (int)param_1) {
        uVar1 = 0xffffffff;
      }
      uVar4 = 0x7fffffff;
      if (-1 >= (int)param_1) {
        uVar4 = 0x80000000;
      }
    }
    else {
      uVar1 = (uint)param_1 & 0x7fffff | 0x800000;
      cVar2 = (char)((uint)param_1 >> 0x17);
      if (uVar5 < 0x96) {
        uVar5 = 0;
        uVar6 = uVar1 >> (0x16U - cVar2 & 0x1f);
      }
      else {
        bVar3 = cVar2 + 0x2a;
        uVar4 = uVar1 << (bVar3 & 0x1f);
        uVar5 = 0 << (bVar3 & 0x1f) | uVar1 >> 0x20 - (bVar3 & 0x1f);
        uVar6 = uVar4;
        if ((bVar3 & 0x20) != 0) {
          uVar6 = 0;
          uVar5 = uVar4;
        }
      }
      uVar1 = -uVar6;
      uVar4 = -(uint)(uVar6 != 0) - uVar5;
      if (-1 < (int)param_1) {
        uVar1 = uVar6;
        uVar4 = uVar5;
      }
    }
  }
  return CONCAT44(uVar4,uVar1);
}

