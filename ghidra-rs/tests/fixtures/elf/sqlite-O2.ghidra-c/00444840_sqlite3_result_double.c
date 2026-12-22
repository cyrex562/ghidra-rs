
void sqlite3_result_double(ulong param_1,long *param_2)

{
  ulong *puVar1;
  
  puVar1 = (ulong *)*param_2;
  if ((*(byte *)((long)puVar1 + 9) & 0x24) == 0) {
    *(undefined2 *)(puVar1 + 1) = 1;
  }
  else {
    vdbeMemClearExternAndSetNull(puVar1);
  }
  if (((~param_1 & 0x7ff0000000000000) == 0) && ((param_1 & 0xfffffffffffff) != 0)) {
    return;
  }
  *puVar1 = param_1;
  *(undefined2 *)(puVar1 + 1) = 8;
  return;
}

