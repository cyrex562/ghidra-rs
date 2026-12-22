
long sqlite3ExprFunction(long *param_1,int *param_2,undefined8 param_3,int param_4)

{
  long lVar1;
  long lVar2;
  
  lVar1 = *param_1;
  lVar2 = sqlite3ExprAlloc(lVar1,0xab,param_3,1);
  if (lVar2 == 0) {
    if (param_2 != (int *)0x0) {
      exprListDeleteNN(lVar1,param_2);
    }
  }
  else {
    if (((param_2 != (int *)0x0) && (*(int *)(*param_1 + 0xa0) < *param_2)) &&
       (*(char *)((long)param_1 + 0x1e) == '\0')) {
      sqlite3ErrorMsg(param_1,"too many arguments on function %T",param_3);
    }
    lVar1 = param_1[6];
    *(uint *)(lVar2 + 4) = *(uint *)(lVar2 + 4) | 4;
    *(int **)(lVar2 + 0x20) = param_2;
    if ((int)lVar1 == 0) {
      exprSetHeight(lVar2);
      if (*(int *)(*param_1 + 0x94) < *(int *)(lVar2 + 0x28)) {
        sqlite3ErrorMsg(param_1,"Expression tree is too large (maximum depth %d)");
      }
    }
    if (param_4 == 1) {
      *(uint *)(lVar2 + 4) = *(uint *)(lVar2 + 4) | 2;
    }
  }
  return lVar2;
}

