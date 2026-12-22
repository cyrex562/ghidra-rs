
int codeDistinct(long param_1,int param_2,int param_3,undefined4 param_4,int *param_5,int param_6)

{
  int iVar1;
  int iVar2;
  long lVar3;
  byte bVar4;
  undefined8 uVar5;
  int iVar6;
  int iVar7;
  
  iVar7 = 0;
  if (param_2 != 1) {
    lVar3 = *(long *)(param_1 + 0x10);
    iVar1 = *param_5;
    if (param_2 == 2) {
      iVar7 = *(int *)(param_1 + 0x38) + 1;
      *(int *)(param_1 + 0x38) = *(int *)(param_1 + 0x38) + iVar1;
      if (0 < iVar1) {
        iVar2 = *(int *)(lVar3 + 0x98);
        iVar6 = 0;
        param_5 = param_5 + 2;
        do {
          uVar5 = sqlite3ExprCollSeq(param_1,*(undefined8 *)param_5);
          if (iVar6 < iVar1 + -1) {
            sqlite3VdbeAddOp3(lVar3,0x34,param_6 + iVar6,iVar2 + iVar1,iVar7 + iVar6);
          }
          else {
            sqlite3VdbeAddOp3(lVar3,0x35,param_6 + iVar6,param_4,iVar7 + iVar6);
          }
          sqlite3VdbeChangeP4(lVar3,0xffffffff,uVar5,0xfffffffe);
          if (0 < *(int *)(lVar3 + 0x98)) {
            *(undefined2 *)
             (*(long *)(lVar3 + 0x90) + ((long)*(int *)(lVar3 + 0x98) * 3 + -3) * 8 + 2) = 0x80;
          }
          iVar6 = iVar6 + 1;
          param_5 = param_5 + 6;
        } while (iVar1 != iVar6);
      }
      sqlite3VdbeAddOp3(lVar3,0x4e,param_6,iVar7,iVar1 + -1);
    }
    else {
      if (*(char *)(param_1 + 0x1f) == '\0') {
        iVar7 = *(int *)(param_1 + 0x38) + 1;
        *(int *)(param_1 + 0x38) = iVar7;
      }
      else {
        bVar4 = *(char *)(param_1 + 0x1f) - 1;
        *(byte *)(param_1 + 0x1f) = bVar4;
        iVar7 = *(int *)(param_1 + 200 + (ulong)bVar4 * 4);
      }
      sqlite3VdbeAddOp4Int(lVar3,0x1f,param_3,param_4,param_6);
      sqlite3VdbeAddOp3(lVar3,0x5f,param_6,iVar1,iVar7);
      sqlite3VdbeAddOp4Int(lVar3,0x88,param_3,iVar7,param_6,iVar1);
      if (0 < *(int *)(lVar3 + 0x98)) {
        *(undefined2 *)(*(long *)(lVar3 + 0x90) + ((long)*(int *)(lVar3 + 0x98) * 3 + -3) * 8 + 2) =
             0x10;
      }
      if (iVar7 != 0) {
        bVar4 = *(byte *)(param_1 + 0x1f);
        if (bVar4 < 8) {
          *(byte *)(param_1 + 0x1f) = bVar4 + 1;
          *(int *)(param_1 + 200 + (ulong)bVar4 * 4) = iVar7;
        }
      }
      iVar7 = param_3;
    }
  }
  return iVar7;
}

