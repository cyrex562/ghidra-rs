
void sqlite3VdbeChangeP2(long *param_1,int param_2,undefined4 param_3)

{
  undefined1 *puVar1;
  
  if (param_2 < 0) {
    param_2 = (int)param_1[0x13] + -1;
  }
  puVar1 = &dummy_68;
  if (*(char *)(*param_1 + 99) == '\0') {
    puVar1 = (undefined1 *)(param_1[0x12] + (long)param_2 * 0x18);
  }
  *(undefined4 *)(puVar1 + 8) = param_3;
  return;
}

