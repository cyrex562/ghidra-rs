
ulong sqlite3_bind_blob(long *param_1,int param_2,long param_3,int param_4,code *param_5)

{
  ulong uVar1;
  long lVar2;
  
  uVar1 = vdbeUnbind();
  if ((int)uVar1 == 0) {
    if (param_3 == 0) {
      uVar1 = 0;
    }
    else {
      uVar1 = sqlite3VdbeMemSetStr
                        (param_1[0x11] + (long)param_2 * 0x38 + -0x38,param_3,(long)param_4,0,
                         param_5);
      if ((int)uVar1 != 0) {
        lVar2 = *param_1;
        *(int *)(lVar2 + 0x50) = (int)uVar1;
        sqlite3ErrorFinish(lVar2,uVar1 & 0xffffffff);
        uVar1 = apiHandleError(*param_1,uVar1 & 0xffffffff);
        return uVar1;
      }
    }
  }
  else if (param_5 + -1 < (code *)0xfffffffffffffffd || param_5 == (code *)0xfffffffffffffffe) {
    uVar1 = uVar1 & 0xffffffff;
    (*param_5)(param_3);
  }
  return uVar1;
}

