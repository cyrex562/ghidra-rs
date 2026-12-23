
undefined8 sqlite3_value_text16be(long param_1)

{
  undefined8 uVar1;
  
  if (param_1 != 0) {
    if ((((*(ushort *)(param_1 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(param_1 + 10) == '\x03'))
    {
      return *(undefined8 *)(param_1 + 0x10);
    }
    if ((*(ushort *)(param_1 + 8) & 1) == 0) {
      uVar1 = valueToText(param_1,3);
      return uVar1;
    }
  }
  return 0;
}

