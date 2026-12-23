
uint __cdecl __fixunssfsi(float param_1)

{
  uint uVar1;
  char cVar2;
  uint uVar3;
  
  uVar3 = (uint)param_1 >> 0x17 & 0xff;
  uVar1 = 0;
  if ((0x7e < uVar3 && -1 < (int)param_1) && (uVar1 = 0xffffffff, 0xffffffdf < uVar3 - 0x9f)) {
    uVar1 = (uint)param_1 & 0x7fffff | 0x800000;
    cVar2 = (char)((uint)param_1 >> 0x17);
    if (uVar3 < 0x96) {
      uVar1 = uVar1 >> (0x16U - cVar2 & 0x1f);
    }
    else {
      uVar1 = uVar1 << (cVar2 + 10U & 0x1f);
    }
  }
  return uVar1;
}

