
int integrityCheckResultRow(long param_1)

{
  int iVar1;
  long lVar2;
  int iVar3;
  int iVar4;
  long lVar5;
  
  sqlite3VdbeAddOp3(param_1,0x52,3,1,0);
  iVar4 = *(int *)(param_1 + 0x98);
  iVar1 = *(int *)(param_1 + 0x9c);
  if (iVar4 < iVar1) {
    lVar5 = (long)iVar4;
    iVar3 = iVar4 + 1;
    lVar2 = *(long *)(param_1 + 0x90);
    *(int *)(param_1 + 0x98) = iVar3;
    *(int *)(lVar2 + 8 + lVar5 * 0x18) = iVar4 + 2;
    *(undefined4 *)(lVar2 + 0xc + lVar5 * 0x18) = 1;
    *(undefined8 *)(lVar2 + 0x10 + lVar5 * 0x18) = 0;
    *(undefined8 *)(lVar2 + lVar5 * 0x18) = 0x100000031;
    if (iVar1 <= iVar3) {
LAB_0041f33d:
      growOp3(param_1,0x45,0,0,0);
      return iVar4;
    }
  }
  else {
    iVar4 = growOp3(param_1,0x31,1,iVar4 + 2,1);
    iVar3 = *(int *)(param_1 + 0x98);
    if (*(int *)(param_1 + 0x9c) <= iVar3) goto LAB_0041f33d;
  }
  lVar5 = (long)iVar3;
  *(int *)(param_1 + 0x98) = iVar3 + 1;
  lVar2 = *(long *)(param_1 + 0x90);
  *(undefined8 *)(lVar2 + lVar5 * 0x18) = 0x45;
  *(undefined8 *)(lVar2 + 8 + lVar5 * 0x18) = 0;
  *(undefined8 *)(lVar2 + 0x10 + lVar5 * 0x18) = 0;
  return iVar4;
}

