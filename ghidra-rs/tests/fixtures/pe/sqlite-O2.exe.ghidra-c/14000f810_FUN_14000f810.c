
longlong FUN_14000f810(longlong param_1,int param_2)

{
  longlong lVar1;
  longlong lVar2;
  int iVar3;
  
  if ((param_1 != 0) && (lVar2 = *(longlong *)(param_1 + 0xb8), lVar2 != 0)) {
    iVar3 = 2;
    do {
      lVar1 = lVar2 + (longlong)iVar3 * 4;
      if (*(int *)(lVar2 + (longlong)iVar3 * 4) == param_2) {
        return lVar1 + 8;
      }
      iVar3 = iVar3 + *(int *)(lVar1 + 4);
    } while (iVar3 < *(int *)(lVar2 + 4));
  }
  return 0;
}

