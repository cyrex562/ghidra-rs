
void codeCompare_part_0_isra_0
               (long param_1,undefined8 param_2,undefined8 param_3,undefined4 param_4,
               undefined4 param_5,undefined4 param_6,undefined4 param_7,byte param_8,int param_9)

{
  undefined1 *puVar1;
  long lVar2;
  byte bVar3;
  byte bVar4;
  int iVar5;
  undefined8 uVar6;
  
  if (param_9 == 0) {
    uVar6 = sqlite3BinaryCompareCollSeq();
  }
  else {
    uVar6 = sqlite3BinaryCompareCollSeq(param_1,param_3,param_2);
  }
  bVar3 = sqlite3ExprAffinity(param_3);
  bVar4 = sqlite3ExprAffinity(param_2);
  if (((char)bVar4 < 'A') || ((char)bVar3 < 'A')) {
    if ((char)bVar4 < 'A') {
      bVar4 = bVar3 | 0x40;
    }
  }
  else if (('B' < (char)bVar4) || (bVar4 = 0x41, 'B' < (char)bVar3)) {
    bVar4 = 0x43;
  }
  lVar2 = *(long *)(param_1 + 0x10);
  iVar5 = *(int *)(lVar2 + 0x98);
  if (iVar5 < *(int *)(lVar2 + 0x9c)) {
    *(int *)(lVar2 + 0x98) = iVar5 + 1;
    puVar1 = (undefined1 *)(*(long *)(lVar2 + 0x90) + (long)iVar5 * 0x18);
    *puVar1 = (char)param_4;
    *(undefined4 *)(puVar1 + 8) = param_7;
    *(undefined2 *)(puVar1 + 2) = 0;
    *(undefined4 *)(puVar1 + 4) = param_6;
    *(undefined4 *)(puVar1 + 0xc) = param_5;
    *(undefined8 *)(puVar1 + 0x10) = 0;
    puVar1[1] = 0;
  }
  else {
    iVar5 = growOp3(lVar2,param_4,param_6,param_7,param_5);
  }
  sqlite3VdbeChangeP4(lVar2,iVar5,uVar6,0xfffffffe);
  iVar5 = *(int *)(*(long *)(param_1 + 0x10) + 0x98);
  if (0 < iVar5) {
    *(ushort *)(*(long *)(*(long *)(param_1 + 0x10) + 0x90) + ((long)iVar5 * 3 + -3) * 8 + 2) =
         (ushort)(bVar4 | param_8);
  }
  return;
}

