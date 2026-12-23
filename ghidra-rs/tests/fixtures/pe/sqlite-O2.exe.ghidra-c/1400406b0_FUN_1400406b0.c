
undefined4 FUN_1400406b0(longlong *param_1,int param_2)

{
  longlong *plVar1;
  longlong lVar2;
  undefined4 uVar3;
  
  plVar1 = (longlong *)param_1[1];
  plVar1[1] = *param_1;
  lVar2 = *plVar1;
  if ((*(int *)(lVar2 + 0x80) < param_2) && (*(char *)(lVar2 + 10) != '\0')) {
    uVar3 = FUN_14002bea0(lVar2,param_2);
    return uVar3;
  }
  return 0;
}

