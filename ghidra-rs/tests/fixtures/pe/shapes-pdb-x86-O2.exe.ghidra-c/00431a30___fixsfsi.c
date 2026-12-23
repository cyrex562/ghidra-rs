
int __cdecl __fixsfsi(float param_1)

{
  int iVar1;
  char cVar2;
  uint uVar3;
  uint uVar4;
  
  iVar1 = 0;
  uVar4 = (uint)param_1 >> 0x17 & 0xff;
  if (0x7e < uVar4) {
    if (0xffffffe0 < uVar4 - 0x9e) {
      uVar3 = (uint)param_1 & 0x7fffff | 0x800000;
      cVar2 = (char)((uint)param_1 >> 0x17);
      if (uVar4 < 0x96) {
        uVar3 = uVar3 >> (0x16U - cVar2 & 0x1f);
      }
      else {
        uVar3 = uVar3 << (cVar2 + 10U & 0x1f);
      }
      uVar4 = -uVar3;
      if (-1 < (int)param_1) {
        uVar4 = uVar3;
      }
      return uVar4;
    }
    iVar1 = 0x7fffffff - ((int)param_1 >> 0x1f);
  }
  return iVar1;
}

