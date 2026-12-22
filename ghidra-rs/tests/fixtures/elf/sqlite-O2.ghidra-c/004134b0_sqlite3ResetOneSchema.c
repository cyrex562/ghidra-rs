
void sqlite3ResetOneSchema(long param_1,int param_2)

{
  ushort *puVar1;
  long lVar2;
  
  if (-1 < param_2) {
    lVar2 = *(long *)(*(long *)(param_1 + 0x20) + 0x38);
    puVar1 = (ushort *)(*(long *)(*(long *)(param_1 + 0x20) + 0x18 + (long)param_2 * 0x20) + 0x72);
    *puVar1 = *puVar1 | 8;
    puVar1 = (ushort *)(lVar2 + 0x72);
    *puVar1 = *puVar1 | 8;
    *(uint *)(param_1 + 0x2c) = *(uint *)(param_1 + 0x2c) & 0xffffffef;
  }
  if ((*(int *)(param_1 + 0x48) != 0) || (*(int *)(param_1 + 0x28) < 1)) {
    return;
  }
  lVar2 = 0;
  do {
    while ((*(byte *)(*(long *)(lVar2 * 0x20 + *(long *)(param_1 + 0x20) + 0x18) + 0x72) & 8) != 0)
    {
      sqlite3SchemaClear();
      lVar2 = lVar2 + 1;
      if (*(int *)(param_1 + 0x28) <= (int)lVar2) {
        return;
      }
    }
    lVar2 = lVar2 + 1;
  } while ((int)lVar2 < *(int *)(param_1 + 0x28));
  return;
}

