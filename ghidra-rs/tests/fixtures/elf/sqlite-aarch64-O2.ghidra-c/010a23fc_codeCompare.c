
void codeCompare(long param_1,long param_2,long param_3,undefined4 param_4,undefined4 param_5,
                undefined4 param_6,undefined4 param_7,byte param_8,int param_9)

{
  uint uVar1;
  byte bVar2;
  byte bVar3;
  long lVar4;
  long lVar5;
  byte bVar6;
  
  if (*(int *)(param_1 + 0x30) != 0) {
    return;
  }
  if (param_9 == 0) {
    lVar5 = param_2;
    if (((*(byte *)(param_2 + 5) & 1) == 0) &&
       ((param_3 == 0 || (lVar5 = param_3, (*(byte *)(param_3 + 5) & 1) == 0)))) {
      lVar4 = sqlite3ExprCollSeq(param_1,param_2);
      lVar5 = param_3;
      goto joined_r0x010a24ac;
    }
  }
  else {
    lVar5 = param_3;
    if (((*(byte *)(param_3 + 5) & 1) == 0) &&
       ((param_2 == 0 || (lVar5 = param_2, (*(byte *)(param_2 + 5) & 1) == 0)))) {
      lVar4 = sqlite3ExprCollSeq(param_1,param_3);
      lVar5 = param_2;
joined_r0x010a24ac:
      if (lVar4 != 0) goto LAB_010a24b8;
    }
  }
  lVar4 = sqlite3ExprCollSeq(param_1,lVar5);
LAB_010a24b8:
  bVar2 = sqlite3ExprAffinity(param_3);
  bVar3 = sqlite3ExprAffinity(param_2);
  if ((bVar2 < 0x41) || (bVar3 < 0x41)) {
    if (0x40 < bVar3) {
      bVar2 = bVar3;
    }
    bVar6 = bVar2 | 0x40;
  }
  else {
    bVar6 = 0x43;
    if (bVar3 < 0x43 && bVar2 < 0x43) {
      bVar6 = 0x41;
    }
  }
  sqlite3VdbeAddOp4(*(undefined8 *)(param_1 + 0x10),param_4,param_6,param_7,param_5,lVar4,0xfffffffe
                   );
  uVar1 = *(uint *)(*(long *)(param_1 + 0x10) + 0x98);
  if (0 < (int)uVar1) {
    *(ushort *)(*(long *)(*(long *)(param_1 + 0x10) + 0x90) + (ulong)uVar1 * 0x18 + -0x16) =
         (ushort)(bVar6 | param_8);
  }
  return;
}

