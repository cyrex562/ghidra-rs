
longlong FUN_1400268a0(undefined8 param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  longlong lVar3;
  undefined1 in_XMM0 [16];
  
  uVar2 = in_XMM0._0_4_ & 0x7fffffff;
  if (uVar2 - 0x800000 < 0x7f000000) {
    lVar3 = 0;
  }
  else if (uVar2 < 0x7f800000) {
    if (uVar2 == 0) {
      lVar3 = 0;
    }
    else {
      uVar1 = 0x1f;
      if (uVar2 != 0) {
        for (; uVar2 >> uVar1 == 0; uVar1 = uVar1 - 1) {
        }
      }
      param_2 = (uVar1 ^ 0x1f) + 0x38 & 0x3f;
      lVar3 = (ulonglong)uVar2 << ((byte)(param_2 + 0x59) & 0x3f);
      if ((param_2 + 0x59 & 0x40) != 0) {
        lVar3 = 0;
      }
    }
  }
  else {
    lVar3 = 0;
  }
  movmskps(param_2,in_XMM0);
  return lVar3;
}

