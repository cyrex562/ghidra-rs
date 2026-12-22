
undefined1 sqlite3_value_subtype(long param_1)

{
  if (*(short *)(param_1 + 8) < 0) {
    return *(undefined1 *)(param_1 + 0xb);
  }
  return 0;
}

