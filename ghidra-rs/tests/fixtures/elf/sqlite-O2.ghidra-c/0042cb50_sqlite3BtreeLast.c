
undefined8 sqlite3BtreeLast(char *param_1,undefined4 *param_2)

{
  undefined8 uVar1;
  
  if ((*param_1 == '\0') && ((param_1[1] & 8U) != 0)) {
    *param_2 = 0;
    return 0;
  }
  uVar1 = moveToRoot();
  if ((int)uVar1 == 0) {
    *param_2 = 0;
    uVar1 = moveToRightmost(param_1);
    if ((int)uVar1 != 0) {
      param_1[1] = param_1[1] & 0xf7;
      return uVar1;
    }
    param_1[1] = param_1[1] | 8;
  }
  else {
    if ((int)uVar1 != 0x10) {
      return uVar1;
    }
    *param_2 = 1;
  }
  return 0;
}

