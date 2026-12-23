
undefined2 sqlite3ExprImpliesNonNullRow(char *param_1,undefined4 param_2)

{
  char cVar1;
  int iVar2;
  undefined1 auStack_50 [8];
  code *local_48;
  undefined8 local_40;
  undefined8 uStack_38;
  undefined2 local_2c;
  undefined4 local_28;
  
  if (param_1 == (char *)0x0) {
    return 0;
  }
  do {
    if ((*(uint *)(param_1 + 4) & 0x41000) == 0) {
      cVar1 = *param_1;
      if (cVar1 == '3') {
        param_1 = *(char **)(param_1 + 0x10);
        if (param_1 == (char *)0x0) {
          return 0;
        }
      }
      else {
        while (cVar1 == ',') {
          iVar2 = sqlite3ExprImpliesNonNullRow(*(undefined8 *)(param_1 + 0x10),param_2);
          if (iVar2 != 0) {
            return 1;
          }
          param_1 = *(char **)(param_1 + 0x18);
          cVar1 = *param_1;
        }
      }
      local_2c = 0;
      uStack_38 = 0;
      local_40 = 0;
      local_48 = impliesNotNullRow;
      local_28 = param_2;
      walkExpr(auStack_50,param_1);
      return local_2c;
    }
    if ((*(uint *)(param_1 + 4) >> 0x12 & 1) == 0) {
      param_1 = param_1 + 0x10;
    }
    else {
      param_1 = (char *)(*(long *)(param_1 + 0x20) + 8);
    }
    param_1 = *(char **)param_1;
  } while (param_1 != (char *)0x0);
  return 0;
}

