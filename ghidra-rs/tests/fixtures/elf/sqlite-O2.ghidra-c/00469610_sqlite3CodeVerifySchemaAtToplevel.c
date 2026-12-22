
void sqlite3CodeVerifySchemaAtToplevel(long param_1,int param_2)

{
  uint uVar1;
  
  uVar1 = 1 << ((byte)param_2 & 0x1f);
  if ((*(uint *)(param_1 + 0x74) & uVar1) == 0) {
    *(uint *)(param_1 + 0x74) = *(uint *)(param_1 + 0x74) | uVar1;
    if (param_2 == 1) {
      sqlite3OpenTempDatabase();
      return;
    }
  }
  return;
}

