
void sqlite3_result_null(long *param_1)

{
  if ((*(ushort *)(*param_1 + 8) & 0x2400) == 0) {
    *(undefined2 *)(*param_1 + 8) = 1;
    return;
  }
  vdbeMemClearExternAndSetNull();
  return;
}

