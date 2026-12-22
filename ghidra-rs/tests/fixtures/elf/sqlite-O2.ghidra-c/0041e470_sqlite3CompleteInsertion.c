
void sqlite3CompleteInsertion
               (long param_1,long param_2,undefined4 param_3,int param_4,ulong param_5,long param_6,
               int param_7,byte param_8,byte param_9)

{
  long *plVar1;
  long lVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  ushort uVar6;
  long lVar7;
  int iVar8;
  long lVar9;
  long lVar10;
  ushort uVar11;
  
  lVar7 = *(long *)(param_2 + 0x10);
  plVar1 = *(long **)(param_1 + 0x10);
  if (lVar7 == 0) {
    lVar10 = 0;
  }
  else {
    lVar10 = 1;
    while( true ) {
      iVar5 = *(int *)(param_6 + -4 + lVar10 * 4);
      if (iVar5 != 0) {
        if (*(long *)(lVar7 + 0x48) != 0) {
          sqlite3VdbeAddOp3(plVar1,0x32,iVar5,(int)plVar1[0x13] + 2,0);
          iVar5 = *(int *)(param_6 + -4 + lVar10 * 4);
        }
        uVar6 = (ushort)param_9 << 4;
        if (((*(byte *)(lVar7 + 99) & 3) == 2) && ((*(byte *)(param_2 + 0x30) & 0x80) != 0)) {
          uVar6 = (ushort)param_7 & 2 | uVar6 | 1;
        }
        iVar8 = param_4 + -1 + (int)lVar10;
        iVar3 = (int)plVar1[0x13];
        uVar11 = *(ushort *)(lVar7 + 0x60);
        if ((*(byte *)(lVar7 + 99) & 8) != 0) {
          uVar11 = *(ushort *)(lVar7 + 0x5e);
        }
        if (iVar3 < *(int *)((long)plVar1 + 0x9c)) {
          lVar9 = (long)iVar3;
          iVar4 = iVar3 + 1;
          lVar2 = plVar1[0x12];
          *(int *)(plVar1 + 0x13) = iVar4;
          *(int *)(lVar2 + 4 + lVar9 * 0x18) = iVar8;
          *(int *)(lVar2 + 8 + lVar9 * 0x18) = iVar5;
          *(int *)(lVar2 + 0xc + lVar9 * 0x18) = iVar5 + 1;
          *(undefined8 *)(lVar2 + 0x10 + lVar9 * 0x18) = 0;
          *(undefined4 *)(lVar2 + lVar9 * 0x18) = 0x88;
        }
        else {
          iVar3 = growOp3(plVar1,0x88,iVar8,iVar5);
          iVar4 = (int)plVar1[0x13];
          uVar6 = uVar6 & 0xff;
        }
        if (*(char *)(*plVar1 + 99) == '\0') {
          lVar2 = plVar1[0x12];
          *(undefined1 *)(lVar2 + 1 + (long)iVar3 * 0x18) = 0xfd;
          *(uint *)(lVar2 + 0x10 + (long)iVar3 * 0x18) = (uint)uVar11;
        }
        if (0 < iVar4) {
          *(ushort *)(plVar1[0x12] + ((long)iVar4 * 3 + -3) * 8 + 2) = uVar6 & 0xff;
        }
      }
      lVar7 = *(long *)(lVar7 + 0x28);
      if (lVar7 == 0) break;
      lVar10 = lVar10 + 1;
    }
    param_5 = param_5 & 0xffffffff;
  }
  if ((*(byte *)(param_2 + 0x30) & 0x80) == 0) {
    uVar6 = 0;
    if ((*(char *)(param_1 + 0x1e) == '\0') && (uVar6 = (ushort)param_7 & 0xff | 1, param_7 == 0)) {
      uVar6 = 0x21;
    }
    sqlite3VdbeAddOp3(plVar1,0x7e,param_3,*(undefined4 *)(param_6 + (long)(int)lVar10 * 4),param_5);
    if ((*(char *)(param_1 + 0x1e) == '\0') && (*(char *)(*plVar1 + 99) == '\0')) {
      lVar7 = (long)(int)plVar1[0x13] * 3 + -3;
      lVar10 = plVar1[0x12];
      *(undefined1 *)(lVar10 + 1 + lVar7 * 8) = 0xfa;
      *(long *)(lVar10 + 0x10 + lVar7 * 8) = param_2;
      iVar5 = (int)plVar1[0x13];
    }
    else {
      iVar5 = (int)plVar1[0x13];
    }
    if (0 < iVar5) {
      *(ushort *)(plVar1[0x12] + ((long)iVar5 * 3 + -3) * 8 + 2) =
           ((ushort)param_9 << 4 | (ushort)param_8 * 8) & 0xff | uVar6;
    }
  }
  return;
}

