
long sqlite3ExprFunction(long *param_1,int *param_2,undefined8 param_3,int param_4)

{
  long lVar1;
  long lVar2;
  
  lVar2 = *param_1;
  lVar1 = sqlite3ExprAlloc(lVar2,0xab,param_3,1);
  if (lVar1 == 0) {
    if (param_2 != (int *)0x0) {
      exprListDeleteNN(lVar2,param_2);
    }
  }
  else {
    if (((param_2 != (int *)0x0) && (*(int *)(*param_1 + 0xa0) < *param_2)) &&
       (*(char *)((long)param_1 + 0x1e) == '\0')) {
      sqlite3ErrorMsg(param_1,"too many arguments on function %T",param_3);
    }
    *(int **)(lVar1 + 0x20) = param_2;
    lVar2 = param_1[6];
    *(uint *)(lVar1 + 4) = *(uint *)(lVar1 + 4) | 4;
    if ((int)lVar2 == 0) {
      exprSetHeight();
      if (*(int *)(*param_1 + 0x94) < *(int *)(lVar1 + 0x28)) {
        sqlite3ErrorMsg(param_1,"Expression tree is too large (maximum depth %d)");
      }
    }
    if (param_4 == 1) {
      *(uint *)(lVar1 + 4) = *(uint *)(lVar1 + 4) | 2;
    }
  }
  return lVar1;
}

