
void sqlite3BeginWriteOperation(long param_1,byte param_2,uint param_3)

{
  uint uVar1;
  
  uVar1 = 1 << (ulong)(param_3 & 0x1f);
  if (*(long *)(param_1 + 0xa0) != 0) {
    param_1 = *(long *)(param_1 + 0xa0);
  }
  if ((*(uint *)(param_1 + 0x74) & uVar1) == 0) {
    *(uint *)(param_1 + 0x74) = *(uint *)(param_1 + 0x74) | uVar1;
    if (param_3 == 1) {
      sqlite3OpenTempDatabase(param_1);
    }
  }
  *(uint *)(param_1 + 0x70) = *(uint *)(param_1 + 0x70) | uVar1;
  *(byte *)(param_1 + 0x20) = *(byte *)(param_1 + 0x20) | param_2;
  return;
}

