
int * parserAddExprIdListTerm
                (long *param_1,int *param_2,undefined8 *param_3,int param_4,int param_5)

{
  int iVar1;
  
  if (param_2 == (int *)0x0) {
    param_2 = (int *)sqlite3ExprListAppendNew(*param_1);
  }
  else {
    iVar1 = *param_2;
    if (iVar1 < param_2[1]) {
      *param_2 = iVar1 + 1;
      (param_2 + (long)iVar1 * 6 + 2)[0] = 0;
      (param_2 + (long)iVar1 * 6 + 2)[1] = 0;
      (param_2 + (long)iVar1 * 6 + 4)[0] = 0;
      (param_2 + (long)iVar1 * 6 + 4)[1] = 0;
      (param_2 + (long)iVar1 * 6 + 6)[0] = 0;
      (param_2 + (long)iVar1 * 6 + 6)[1] = 0;
    }
    else {
      param_2 = (int *)sqlite3ExprListAppendGrow(*param_1,param_2,0);
    }
  }
  if (((param_4 != 0) || (param_5 != -1)) && (*(char *)(*param_1 + 0xc5) == '\0')) {
    sqlite3ErrorMsg(param_1,"syntax error after column name \"%.*s\"",*(undefined4 *)(param_3 + 1),
                    *param_3);
  }
  sqlite3ExprListSetName(param_1,param_2,param_3,1);
  return param_2;
}

