
c_char * sqlite3ColumnType(undefined8 *param_1,c_char *param_2)

{
  usize uVar1;
  c_char *s;
  
  if ((*(ushort *)((long)param_1 + 0xe) >> 2 & 1) != 0) {
    s = (c_char *)*param_1;
    uVar1 = strlen(s);
    return s + uVar1 + 1;
  }
  if (*(byte *)(param_1 + 1) >> 4 != 0) {
    param_2 = (&sqlite3StdType)[(*(byte *)(param_1 + 1) >> 4) - 1];
  }
  return param_2;
}

