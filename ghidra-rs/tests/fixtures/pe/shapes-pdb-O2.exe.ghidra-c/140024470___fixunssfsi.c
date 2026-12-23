
uint __cdecl __fixunssfsi(float param_1)

{
  char cVar1;
  uint uVar2;
  uint uVar3;
  
  uVar3 = (uint)param_1 >> 0x17 & 0xff;
  uVar2 = 0;
  if ((0x7e < uVar3 && -1 < (int)param_1) && (uVar2 = 0xffffffff, 0xffffffdf < uVar3 - 0x9f)) {
    uVar2 = (uint)param_1 & 0x7fffff | 0x800000;
    cVar1 = (char)((uint)param_1 >> 0x17);
    if (uVar3 < 0x96) {
      uVar2 = uVar2 >> (0x16U - cVar1 & 0x1f);
    }
    else {
      uVar2 = uVar2 << (cVar1 + 10U & 0x1f);
    }
  }
  return uVar2;
}

