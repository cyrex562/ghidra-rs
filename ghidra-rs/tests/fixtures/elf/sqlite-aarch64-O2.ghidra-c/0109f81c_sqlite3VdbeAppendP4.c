
void sqlite3VdbeAppendP4(long *param_1,undefined8 param_2,undefined4 param_3)

{
  long lVar1;
  
  if (*(char *)(*param_1 + 99) == '\0') {
    lVar1 = param_1[0x12] + (long)(int)param_1[0x13] * 0x18;
    *(char *)(lVar1 + -0x17) = (char)param_3;
    *(undefined8 *)(lVar1 + -8) = param_2;
    return;
  }
  freeP4(*param_1,param_3,param_2);
  return;
}

