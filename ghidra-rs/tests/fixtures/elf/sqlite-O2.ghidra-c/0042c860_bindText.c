
ulong bindText(long *param_1,int param_2,long param_3,undefined8 param_4,code *param_5,char param_6)

{
  uint uVar1;
  int iVar2;
  ulong uVar3;
  long lVar4;
  
  uVar1 = vdbeUnbind(param_1,param_2);
  if (uVar1 == 0) {
    if (param_3 != 0) {
      lVar4 = ((long)param_2 + -1) * 0x38 + param_1[0x11];
      iVar2 = sqlite3VdbeMemSetStr(lVar4,param_3,param_4,param_6,param_5);
      if (iVar2 == 0) {
        if (param_6 != '\0') {
          if (((*(byte *)(lVar4 + 8) & 2) == 0) ||
             (*(char *)(*param_1 + 0x60) == *(char *)(lVar4 + 10))) goto LAB_0042c8fb;
          iVar2 = sqlite3VdbeMemTranslate(lVar4);
        }
        if (iVar2 == 0) goto LAB_0042c8fb;
      }
      lVar4 = *param_1;
      *(int *)(lVar4 + 0x50) = iVar2;
      sqlite3ErrorFinish(lVar4,iVar2);
      uVar3 = apiHandleError(*param_1,iVar2);
      return uVar3;
    }
  }
  else if (param_5 + -1 < (code *)0xfffffffffffffffe) {
    (*param_5)(param_3);
  }
LAB_0042c8fb:
  return (ulong)uVar1;
}

