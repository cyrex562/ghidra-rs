
void sqlite3BeginWriteOperation(long param_1,byte param_2,int param_3)

{
  long lVar1;
  uint uVar2;
  
  lVar1 = *(long *)(param_1 + 0xa0);
  if (*(long *)(param_1 + 0xa0) == 0) {
    lVar1 = param_1;
  }
  uVar2 = 1 << ((byte)param_3 & 0x1f);
  if (((*(uint *)(lVar1 + 0x74) & uVar2) == 0) &&
     (*(uint *)(lVar1 + 0x74) = *(uint *)(lVar1 + 0x74) | uVar2, param_3 == 1)) {
    sqlite3OpenTempDatabase(lVar1);
    *(byte *)(lVar1 + 0x20) = *(byte *)(lVar1 + 0x20) | param_2;
    *(uint *)(lVar1 + 0x70) = *(uint *)(lVar1 + 0x70) | 2;
    return;
  }
  *(uint *)(lVar1 + 0x70) = *(uint *)(lVar1 + 0x70) | uVar2;
  *(byte *)(lVar1 + 0x20) = *(byte *)(lVar1 + 0x20) | param_2;
  return;
}

