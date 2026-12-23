
longlong FUN_140002070(char *param_1,undefined8 param_2,longlong *param_3,longlong param_4)

{
  longlong *plVar1;
  int iVar2;
  undefined8 uVar3;
  longlong lVar4;
  
  uVar3 = FUN_1400020d0(param_1,param_2,param_3,param_4);
  if ((int)uVar3 == 0) {
    if (param_1 == (char *)0x0) {
      return DAT_14011e840;
    }
    lVar4 = DAT_14011e840;
    if (DAT_14011e840 == 0) {
      return 0;
    }
    do {
      iVar2 = strcmp(param_1,*(char **)(lVar4 + 0x18));
      if (iVar2 == 0) {
        return lVar4;
      }
      plVar1 = (longlong *)(lVar4 + 0x10);
      lVar4 = *plVar1;
    } while (*plVar1 != 0);
  }
  return 0;
}

