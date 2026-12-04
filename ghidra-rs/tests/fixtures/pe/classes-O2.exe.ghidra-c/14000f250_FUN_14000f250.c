
int FUN_14000f250(longlong param_1,longlong param_2,longlong param_3)

{
  int iVar1;
  longlong lVar2;
  
  if (param_3 != 0) {
    lVar2 = 0;
    do {
      iVar1 = (uint)*(byte *)(param_1 + lVar2) - (uint)*(byte *)(param_2 + lVar2);
      if (iVar1 != 0) {
        return iVar1;
      }
      lVar2 = lVar2 + 1;
    } while (param_3 != lVar2);
  }
  return 0;
}

