
void sqlite3_result_null(long *param_1)

{
  if ((*(byte *)(*param_1 + 9) & 0x24) == 0) {
    *(undefined2 *)(*param_1 + 8) = 1;
    return;
  }
  vdbeMemClearExternAndSetNull();
  return;
}

