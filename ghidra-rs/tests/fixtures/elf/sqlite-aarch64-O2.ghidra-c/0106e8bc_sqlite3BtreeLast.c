
undefined8 sqlite3BtreeLast(char *param_1,undefined4 *param_2)

{
  undefined8 uVar1;
  byte bVar2;
  
  if ((*param_1 == '\0') && (((byte)param_1[1] >> 3 & 1) != 0)) {
    uVar1 = 0;
    *param_2 = 0;
  }
  else {
    uVar1 = moveToRoot(param_1);
    if ((int)uVar1 == 0x10) {
      uVar1 = 0;
      *param_2 = 1;
    }
    else if ((int)uVar1 == 0) {
      *param_2 = 0;
      uVar1 = moveToRightmost(param_1);
      if ((int)uVar1 == 0) {
        bVar2 = param_1[1] | 8;
      }
      else {
        bVar2 = param_1[1] & 0xf7;
      }
      param_1[1] = bVar2;
    }
  }
  return uVar1;
}

