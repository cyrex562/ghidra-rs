
longlong FUN_14001b460(longlong *param_1)

{
  ushort uVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  
  uVar1 = *(ushort *)((longlong)param_1 + 0x12);
  if ((uVar1 & 0x200) == 0) {
    lVar4 = 0;
  }
  else {
    lVar4 = *param_1;
    lVar2 = FUN_1400d1d60(lVar4);
    if ((uVar1 & 4) == 0) {
      lVar4 = lVar4 + lVar2;
    }
    else {
      lVar3 = FUN_1400d1d60(lVar4 + lVar2 + 1);
      lVar4 = lVar3 + lVar4 + lVar2 + 1;
    }
    lVar4 = lVar4 + 1;
  }
  return lVar4;
}

