
long64 __cdecl __fixhfdi(float2 param_1)

{
  uint uVar1;
  byte bVar2;
  ushort uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  
  uVar3 = (ushort)param_1 >> 10 & 0x1f;
  uVar1 = 0;
  uVar4 = 0;
  if (0xe < uVar3) {
    if (uVar3 == 0x1f) {
      uVar1 = 0;
      if (-1 < (short)param_1) {
        uVar1 = 0xffffffff;
      }
      uVar4 = 0x7fffffff;
      if (-1 >= (short)param_1) {
        uVar4 = 0x80000000;
      }
    }
    else {
      uVar1 = (ushort)param_1 & 0x3ff | 0x400;
      if (uVar3 < 0x19) {
        uVar5 = 0;
        uVar6 = uVar1 >> (9 - (byte)((ushort)param_1 >> 10) & 0xf);
      }
      else {
        bVar2 = (char)uVar3 + 0x27;
        uVar4 = uVar1 << (bVar2 & 0x1f);
        uVar5 = 0 << (bVar2 & 0x1f) | uVar1 >> 0x20 - (bVar2 & 0x1f);
        uVar6 = uVar4;
        if ((bVar2 & 0x20) != 0) {
          uVar6 = 0;
          uVar5 = uVar4;
        }
      }
      uVar1 = -uVar6;
      uVar4 = -(uint)(uVar6 != 0) - uVar5;
      if (-1 < (short)param_1) {
        uVar1 = uVar6;
        uVar4 = uVar5;
      }
    }
  }
  return CONCAT44(uVar4,uVar1);
}

