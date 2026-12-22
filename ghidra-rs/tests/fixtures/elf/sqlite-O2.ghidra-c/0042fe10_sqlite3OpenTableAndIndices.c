
ulong sqlite3OpenTableAndIndices
                (long *param_1,undefined8 *param_2,int param_3,byte param_4,int param_5,
                char *param_6,int *param_7,int *param_8)

{
  long lVar1;
  long lVar2;
  long lVar3;
  int iVar4;
  int *piVar5;
  long *plVar6;
  long lVar7;
  int iVar8;
  int iVar9;
  ulong uVar10;
  byte local_41;
  
  if (*(char *)((long)param_2 + 0x3f) == '\x01') {
    *param_8 = -999;
    *param_7 = -999;
    return 0;
  }
  lVar1 = param_2[0xc];
  lVar7 = *param_1;
  if (lVar1 == 0) {
    iVar4 = -0x8000;
  }
  else {
    lVar2 = *(long *)(lVar7 + 0x20);
    if (lVar1 == *(long *)(lVar2 + 0x18)) {
      iVar4 = 0;
    }
    else {
      iVar4 = 0;
      plVar6 = (long *)(lVar2 + 0x38);
      do {
        iVar4 = iVar4 + 1;
        lVar2 = *plVar6;
        plVar6 = plVar6 + 4;
      } while (lVar1 != lVar2);
    }
  }
  lVar1 = param_1[2];
  if (param_5 < 0) {
    param_5 = *(int *)((long)param_1 + 0x34);
  }
  iVar8 = param_5 + 1;
  if (param_7 != (int *)0x0) {
    *param_7 = param_5;
  }
  if (((*(byte *)(param_2 + 6) & 0x80) == 0) && ((param_6 == (char *)0x0 || (*param_6 != '\0')))) {
    sqlite3OpenTable(param_1,param_5,iVar4,param_2,param_3);
  }
  else if ((iVar4 != 1) &&
          (*(char *)(*(long *)((long)iVar4 * 0x20 + *(long *)(lVar7 + 0x20) + 8) + 0x11) != '\0')) {
    lockTable(param_1,iVar4,*(undefined4 *)(param_2 + 5),param_3 == 0x65,*param_2);
  }
  if (param_8 != (int *)0x0) {
    *param_8 = iVar8;
  }
  lVar7 = param_2[2];
  if (lVar7 == 0) {
    uVar10 = 0;
  }
  else {
    uVar10 = 1;
    iVar9 = iVar8;
    local_41 = param_4;
    while( true ) {
      iVar8 = iVar9 + 1;
      if (((*(byte *)(lVar7 + 99) & 3) == 2) && ((*(byte *)(param_2 + 6) & 0x80) != 0)) {
        if (param_7 != (int *)0x0) {
          *param_7 = iVar9;
        }
        local_41 = 0;
      }
      if ((param_6 == (char *)0x0) || (param_6[uVar10] != '\0')) {
        sqlite3VdbeAddOp3(lVar1,param_3,iVar9,*(undefined4 *)(lVar7 + 0x58),iVar4);
        plVar6 = (long *)param_1[2];
        piVar5 = (int *)sqlite3KeyInfoOfIndex(param_1,lVar7);
        if (piVar5 != (int *)0x0) {
          if (*(char *)(*plVar6 + 99) == '\0') {
            lVar3 = plVar6[0x12];
            lVar2 = (long)(int)plVar6[0x13] * 3 + -3;
            *(undefined1 *)(lVar3 + 1 + lVar2 * 8) = 0xf7;
            *(int **)(lVar3 + 0x10 + lVar2 * 8) = piVar5;
          }
          else if ((*(long *)(*plVar6 + 0x2f8) == 0) && (*piVar5 = *piVar5 + -1, *piVar5 == 0)) {
            sqlite3DbFreeNN(*(undefined8 *)(piVar5 + 4),piVar5);
          }
        }
        if (0 < *(int *)(lVar1 + 0x98)) {
          *(ushort *)(*(long *)(lVar1 + 0x90) + ((long)*(int *)(lVar1 + 0x98) * 3 + -3) * 8 + 2) =
               (ushort)local_41;
        }
      }
      lVar7 = *(long *)(lVar7 + 0x28);
      if (lVar7 == 0) break;
      uVar10 = uVar10 + 1;
      iVar9 = iVar8;
    }
    uVar10 = uVar10 & 0xffffffff;
  }
  if (*(int *)((long)param_1 + 0x34) < iVar8) {
    *(int *)((long)param_1 + 0x34) = iVar8;
  }
  return uVar10;
}

