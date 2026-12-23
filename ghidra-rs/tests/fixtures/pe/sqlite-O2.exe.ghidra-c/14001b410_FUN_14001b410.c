
longlong FUN_14001b410(longlong *param_1,longlong param_2)

{
  longlong lVar1;
  longlong lVar2;
  uint uVar3;
  
  if ((*(byte *)((longlong)param_1 + 0x12) & 4) == 0) {
    uVar3 = *(uint *)(param_1 + 1) >> 4 & 0xf;
    if (uVar3 != 0) {
      param_2 = *(longlong *)(&DAT_14011cc28 + (ulonglong)uVar3 * 8);
    }
  }
  else {
    lVar1 = *param_1;
    lVar2 = FUN_1400d1d60(lVar1);
    param_2 = lVar2 + lVar1 + 1;
  }
  return param_2;
}

