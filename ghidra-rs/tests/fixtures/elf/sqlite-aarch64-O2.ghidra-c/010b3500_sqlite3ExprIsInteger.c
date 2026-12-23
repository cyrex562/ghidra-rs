
undefined8 sqlite3ExprIsInteger(char *param_1,int *param_2)

{
  undefined8 uVar1;
  int local_4;
  
  while( true ) {
    if (param_1 == (char *)0x0) {
      return 0;
    }
    if (((byte)param_1[5] >> 2 & 1) != 0) {
      *param_2 = *(int *)(param_1 + 8);
      return 1;
    }
    if (*param_1 != -0x53) break;
    param_1 = *(char **)(param_1 + 0x10);
  }
  if (*param_1 != -0x54) {
    return 0;
  }
  local_4 = 0;
  uVar1 = sqlite3ExprIsInteger(*(undefined8 *)(param_1 + 0x10),&local_4);
  if ((int)uVar1 == 0) {
    return uVar1;
  }
  *param_2 = -local_4;
  return 1;
}

