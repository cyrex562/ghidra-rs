
void sqlite3PExprAddSelect(long *param_1,long param_2,long param_3)

{
  long lVar1;
  
  if (param_2 == 0) {
    if (param_3 != 0) {
      clearSelect(*param_1,param_3,1);
      return;
    }
  }
  else {
    lVar1 = param_1[6];
    *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 0x200800;
    *(long *)(param_2 + 0x20) = param_3;
    if ((int)lVar1 == 0) {
      exprSetHeight(param_2);
      if (*(int *)(*param_1 + 0x94) < *(int *)(param_2 + 0x28)) {
        sqlite3ErrorMsg(param_1,"Expression tree is too large (maximum depth %d)");
        return;
      }
      return;
    }
  }
  return;
}

