
void sqlite3ResetOneSchema(long param_1,uint param_2)

{
  ushort uVar1;
  int iVar2;
  long lVar3;
  long lVar4;
  
  if (-1 < (int)param_2) {
    lVar3 = *(long *)(*(long *)(param_1 + 0x20) + 0x38);
    lVar4 = *(long *)(*(long *)(param_1 + 0x20) + (ulong)param_2 * 0x20 + 0x18);
    *(ushort *)(lVar4 + 0x72) = *(ushort *)(lVar4 + 0x72) | 8;
    uVar1 = *(ushort *)(lVar3 + 0x72);
    *(uint *)(param_1 + 0x2c) = *(uint *)(param_1 + 0x2c) & 0xffffffef;
    *(ushort *)(lVar3 + 0x72) = uVar1 | 8;
  }
  if ((*(int *)(param_1 + 0x48) == 0) && (iVar2 = *(int *)(param_1 + 0x28), 0 < iVar2)) {
    lVar3 = 0;
    lVar4 = 0x18;
    do {
      if ((*(ushort *)(*(long *)(*(long *)(param_1 + 0x20) + lVar4) + 0x72) >> 3 & 1) != 0) {
        sqlite3SchemaClear();
        iVar2 = *(int *)(param_1 + 0x28);
      }
      lVar3 = lVar3 + 1;
      lVar4 = lVar4 + 0x20;
    } while (lVar3 < iVar2);
  }
  return;
}

