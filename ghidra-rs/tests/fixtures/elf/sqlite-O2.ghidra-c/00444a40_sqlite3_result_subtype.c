
void sqlite3_result_subtype(long *param_1,undefined1 param_2)

{
  ushort *puVar1;
  long lVar2;
  
  lVar2 = *param_1;
  puVar1 = (ushort *)(lVar2 + 8);
  *puVar1 = *puVar1 | 0x8000;
  *(undefined1 *)(lVar2 + 0xb) = param_2;
  return;
}

