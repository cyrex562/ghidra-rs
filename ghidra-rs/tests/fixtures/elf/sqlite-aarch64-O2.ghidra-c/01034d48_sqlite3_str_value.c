
undefined8 sqlite3_str_value(long param_1)

{
  if ((param_1 == 0) || (*(uint *)(param_1 + 0x18) == 0)) {
    return 0;
  }
  *(undefined1 *)(*(long *)(param_1 + 8) + (ulong)*(uint *)(param_1 + 0x18)) = 0;
  return *(undefined8 *)(param_1 + 8);
}

