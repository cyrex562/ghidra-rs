
ulonglong FUN_140003eb0(longlong param_1,longlong *param_2)

{
  uint uVar1;
  longlong *plVar2;
  int iVar3;
  longlong lVar4;
  ulonglong uVar5;
  
  while( true ) {
    if (param_2 == (longlong *)0x0) {
      return 0;
    }
    lVar4 = FUN_140003560(param_2,&PTR_PTR_140055b88,(longlong *)&PTR_PTR_140055c68,0);
    if (lVar4 == 0) {
      return 0;
    }
    uVar1 = *(uint *)(param_1 + 0x10);
    if ((*(uint *)(lVar4 + 0x10) & ~uVar1) != 0) {
      return 0;
    }
    plVar2 = *(longlong **)(param_1 + 0x18);
    param_2 = *(longlong **)(lVar4 + 0x18);
    if ((char *)plVar2[1] == (char *)param_2[1]) break;
    iVar3 = strcmp((char *)plVar2[1],(char *)param_2[1]);
    if (iVar3 == 0) {
      return 1;
    }
    if ((uVar1 & 1) == 0) {
      return 0;
    }
    param_1 = FUN_140003560(plVar2,&PTR_PTR_140055b88,(longlong *)&PTR_PTR_140055c68,0);
    if (param_1 == 0) {
      lVar4 = FUN_140003560(plVar2,&PTR_PTR_140055b88,(longlong *)&PTR_PTR_140055ce8,0);
      if (lVar4 == 0) {
        return 0;
      }
      uVar5 = FUN_140003fb0(lVar4,param_2);
      return uVar5;
    }
  }
  return 1;
}

