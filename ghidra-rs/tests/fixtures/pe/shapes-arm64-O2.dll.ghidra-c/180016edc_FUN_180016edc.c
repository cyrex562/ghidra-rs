
void FUN_180016edc(uint param_1,int param_2)

{
  uint uVar1;
  uint uVar2;
  
  if (NAN((float)(float2)param_1) || 0x1e < (param_1 >> 10 & 0x1f)) {
    return;
  }
  uVar2 = (param_1 & 0x7fffffff) >> 10 & 0x1f;
  uVar1 = 5 - ((int)LZCOUNT((param_1 & 0x7fff) << 1) - 0x10U & 0xffff);
  if (uVar2 != 0) {
    uVar1 = uVar2;
  }
  if (param_2 < 0) {
    if (param_2 + uVar1 == 0 || (int)(param_2 + uVar1) < 0 != SCARRY4(param_2,uVar1)) {
      if (param_2 < (int)(-10 - uVar1)) {
        return;
      }
      return;
    }
  }
  else {
    if ((int)(0x1e - uVar1) < param_2) {
      return;
    }
    if (((int)(uVar1 + param_2) < 1) || ((int)uVar1 < 1)) {
      return;
    }
  }
  return;
}

