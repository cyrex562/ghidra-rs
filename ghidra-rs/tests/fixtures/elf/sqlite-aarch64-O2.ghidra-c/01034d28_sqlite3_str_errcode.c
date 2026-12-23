
undefined1 sqlite3_str_errcode(long param_1)

{
  if (param_1 == 0) {
    return 7;
  }
  return *(undefined1 *)(param_1 + 0x1c);
}

