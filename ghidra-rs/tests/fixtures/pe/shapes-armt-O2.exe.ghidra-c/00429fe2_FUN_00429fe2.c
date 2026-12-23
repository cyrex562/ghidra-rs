
int FUN_00429fe2(uint param_1)

{
  uint uVar1;
  int iVar2;
  
  uVar1 = param_1 & 0x7fffffff;
  if (uVar1 - 0x800000 >> 0x18 < 0x7f) {
    iVar2 = param_1 << 0x1d;
  }
  else if (uVar1 < 0x7f800000) {
    if (uVar1 == 0) {
      iVar2 = 0;
    }
    else {
      iVar2 = uVar1 << LZCOUNT(uVar1) + 0x15;
      if (-1 < LZCOUNT(uVar1) + -0xb) {
        iVar2 = 0;
      }
    }
  }
  else {
    iVar2 = param_1 << 0x1d;
  }
  return iVar2;
}

