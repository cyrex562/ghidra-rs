
void sqlite3CodeVerifySchema(long param_1,uint param_2)

{
  uint uVar1;
  
  uVar1 = 1 << (ulong)(param_2 & 0x1f);
  if (*(long *)(param_1 + 0xa0) != 0) {
    param_1 = *(long *)(param_1 + 0xa0);
  }
  if ((*(uint *)(param_1 + 0x74) & uVar1) == 0) {
    *(uint *)(param_1 + 0x74) = *(uint *)(param_1 + 0x74) | uVar1;
    if (param_2 == 1) {
      sqlite3OpenTempDatabase();
      return;
    }
  }
  return;
}

