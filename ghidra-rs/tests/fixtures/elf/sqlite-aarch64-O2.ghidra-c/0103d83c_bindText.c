
ulong bindText(long *param_1,int param_2,long param_3,undefined8 param_4,code *param_5,uint param_6)

{
  ulong uVar1;
  long lVar2;
  
  uVar1 = vdbeUnbind();
  if ((int)uVar1 != 0) {
    if (param_5 + -1 < (code *)0xfffffffffffffffd || param_5 == (code *)0xfffffffffffffffe) {
      (*param_5)(param_3);
      return uVar1 & 0xffffffff;
    }
    return uVar1;
  }
  if (param_3 == 0) {
    return 0;
  }
  lVar2 = param_1[0x11] + (long)param_2 * 0x38;
  uVar1 = sqlite3VdbeMemSetStr(lVar2 + -0x38,param_3,param_4,param_6,param_5);
  if (((param_6 & 0xff) != 0) && ((int)uVar1 == 0)) {
    if ((*(ushort *)(lVar2 + -0x30) >> 1 & 1) == 0) {
      return 0;
    }
    if (*(char *)(*param_1 + 0x60) == *(char *)(lVar2 + -0x2e)) {
      return 0;
    }
    uVar1 = sqlite3VdbeMemTranslate(lVar2 + -0x38);
  }
  if ((int)uVar1 == 0) {
    return uVar1;
  }
  lVar2 = *param_1;
  *(int *)(lVar2 + 0x50) = (int)uVar1;
  sqlite3ErrorFinish(lVar2,uVar1 & 0xffffffff);
  uVar1 = apiHandleError(*param_1,uVar1 & 0xffffffff);
  return uVar1;
}

