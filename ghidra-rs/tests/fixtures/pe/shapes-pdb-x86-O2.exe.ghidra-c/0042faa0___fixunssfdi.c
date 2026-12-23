
ulong64 __cdecl __fixunssfdi(float param_1)

{
  char cVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  
  uVar5 = (uint)param_1 >> 0x17 & 0xff;
  if (uVar5 < 0x7f || (int)param_1 < 0) {
    return 0;
  }
  if (uVar5 - 0xbf < 0xffffffc0) {
    return 0xffffffffffffffff;
  }
  uVar3 = (uint)param_1 & 0x7fffff | 0x800000;
  cVar1 = (char)((uint)param_1 >> 0x17);
  if (uVar5 < 0x96) {
    uVar5 = 0;
    uVar3 = uVar3 >> (0x16U - cVar1 & 0x1f);
  }
  else {
    bVar2 = cVar1 + 0x2a;
    uVar4 = uVar3 << (bVar2 & 0x1f);
    uVar5 = 0 << (bVar2 & 0x1f) | uVar3 >> 0x20 - (bVar2 & 0x1f);
    uVar3 = uVar4;
    if ((bVar2 & 0x20) != 0) {
      uVar3 = 0;
      uVar5 = uVar4;
    }
  }
  return CONCAT44(uVar5,uVar3);
}

