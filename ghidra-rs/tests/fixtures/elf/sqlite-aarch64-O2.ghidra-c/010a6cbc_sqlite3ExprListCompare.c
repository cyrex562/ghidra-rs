
undefined8 sqlite3ExprListCompare(int *param_1,int *param_2,undefined4 param_3)

{
  int *piVar1;
  undefined8 uVar2;
  long lVar3;
  
  if (param_1 == (int *)0x0 && param_2 == (int *)0x0) {
    return 0;
  }
  uVar2 = 1;
  if (((param_1 != (int *)0x0) && (param_2 != (int *)0x0)) && (*param_1 == *param_2)) {
    if (*param_1 < 1) {
      uVar2 = 0;
    }
    else {
      lVar3 = 0;
      piVar1 = param_1;
      while( true ) {
        if ((char)piVar1[6] != (char)param_2[6]) break;
        uVar2 = sqlite3ExprCompare(0,*(undefined8 *)(piVar1 + 2),*(undefined8 *)(param_2 + 2),
                                   param_3);
        if ((int)uVar2 != 0) {
          return uVar2;
        }
        lVar3 = lVar3 + 1;
        piVar1 = piVar1 + 6;
        param_2 = param_2 + 6;
        if (*param_1 <= lVar3) {
          return uVar2;
        }
      }
      uVar2 = 1;
    }
  }
  return uVar2;
}

