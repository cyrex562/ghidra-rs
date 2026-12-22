
uint sqlite3_txn_state(long param_1,long param_2)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  long lVar5;
  
  if (param_2 == 0) {
    iVar1 = *(int *)(param_1 + 0x28) + -1;
    if (iVar1 < 0) {
      return 0xffffffff;
    }
    iVar2 = 0;
  }
  else {
    iVar1 = sqlite3FindDbName();
    iVar2 = iVar1;
    if (iVar1 < 0) {
      return 0xffffffff;
    }
  }
  lVar5 = (long)iVar2 * 0x20 + *(long *)(param_1 + 0x20);
  uVar4 = 0xffffffff;
  do {
    uVar3 = 0;
    if (*(long *)(lVar5 + 8) != 0) {
      uVar3 = (uint)*(byte *)(*(long *)(lVar5 + 8) + 0x10);
    }
    if ((int)uVar4 < (int)uVar3) {
      uVar4 = uVar3;
    }
    lVar5 = lVar5 + 0x20;
  } while (lVar5 != *(long *)(param_1 + 0x20) + 0x20 +
                    ((ulong)(uint)(iVar1 - iVar2) + (long)iVar2) * 0x20);
  return uVar4;
}

