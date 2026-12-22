
undefined8 pragmaVtabClose(long param_1)

{
  sqlite3_finalize(*(undefined8 *)(param_1 + 8));
  *(undefined8 *)(param_1 + 8) = 0;
  sqlite3_free(*(undefined8 *)(param_1 + 0x18));
  *(undefined8 *)(param_1 + 0x18) = 0;
  sqlite3_free(*(undefined8 *)(param_1 + 0x20));
  *(undefined8 *)(param_1 + 0x20) = 0;
  sqlite3_free(param_1);
  return 0;
}

