
void sqlite3_result_subtype(long *param_1,undefined1 param_2)

{
  long lVar1;
  
  lVar1 = *param_1;
  *(undefined1 *)(lVar1 + 0xb) = param_2;
  *(ushort *)(lVar1 + 8) = *(ushort *)(lVar1 + 8) | 0x8000;
  return;
}

