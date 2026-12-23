
ulong sqlite3OpenTableAndIndices
                (long *param_1,undefined8 *param_2,int param_3,ushort param_4,int param_5,
                char *param_6,int *param_7,uint *param_8)

{
  int iVar1;
  undefined4 uVar2;
  int *piVar3;
  long lVar4;
  int iVar5;
  long lVar6;
  undefined8 uVar7;
  undefined1 *puVar8;
  long lVar9;
  long *plVar10;
  uint uVar11;
  int iVar12;
  ulong uVar13;
  
  if (*(char *)((long)param_2 + 0x3f) == '\x01') {
    uVar13 = 0;
    *param_8 = 0xfffffc19;
    *param_7 = -999;
    goto LAB_010d7124;
  }
  lVar6 = *param_1;
  if (param_2[0xc] == 0) {
    iVar12 = -0x8000;
    if (param_5 < 0) goto LAB_010d7100;
LAB_010d6e44:
    lVar9 = param_1[2];
  }
  else {
    iVar12 = -1;
    plVar10 = (long *)(*(long *)(lVar6 + 0x20) + 0x18);
    do {
      lVar9 = *plVar10;
      iVar12 = iVar12 + 1;
      plVar10 = plVar10 + 4;
    } while (lVar9 != param_2[0xc]);
    if (-1 < param_5) goto LAB_010d6e44;
LAB_010d7100:
    param_5 = *(int *)((long)param_1 + 0x34);
    lVar9 = param_1[2];
  }
  if (param_7 != (int *)0x0) {
    *param_7 = param_5;
  }
  uVar11 = param_5 + 1;
  if ((*(char *)(param_2 + 6) < '\0') || ((param_6 != (char *)0x0 && (*param_6 == '\0')))) {
    if ((iVar12 != 1) &&
       (*(char *)(*(long *)(*(long *)(lVar6 + 0x20) + (long)iVar12 * 0x20 + 8) + 0x11) != '\0')) {
      lockTable(param_1,iVar12,*(undefined4 *)(param_2 + 5),param_3 == 0x65,*param_2);
    }
  }
  else {
    sqlite3OpenTable(param_1,param_5,iVar12,param_2,param_3);
  }
  if (param_8 != (uint *)0x0) {
    *param_8 = uVar11;
  }
  lVar6 = param_2[2];
  if (lVar6 == 0) {
    uVar13 = 0;
  }
  else {
    uVar13 = 0;
    do {
      iVar5 = uVar11 + (int)uVar13;
      if ((*(ushort *)(lVar6 + 99) & 3) == 2) {
        if ((*(uint *)(param_2 + 6) & 0x80) != 0) {
          param_4 = 0;
        }
        if ((param_7 != (int *)0x0) && ((*(uint *)(param_2 + 6) & 0x80) != 0)) {
          param_4 = 0;
          *param_7 = iVar5;
        }
      }
      if ((param_6 == (char *)0x0) || (param_6[uVar13 + 1] != '\0')) {
        iVar1 = *(int *)(lVar9 + 0x98);
        uVar2 = *(undefined4 *)(lVar6 + 0x58);
        if (iVar1 < *(int *)(lVar9 + 0x9c)) {
          puVar8 = (undefined1 *)(*(long *)(lVar9 + 0x90) + (long)iVar1 * 0x18);
          *(int *)(lVar9 + 0x98) = iVar1 + 1;
          *puVar8 = (char)param_3;
          *(undefined2 *)(puVar8 + 2) = 0;
          *(int *)(puVar8 + 4) = iVar5;
          *(undefined4 *)(puVar8 + 8) = uVar2;
          *(int *)(puVar8 + 0xc) = iVar12;
          *(undefined8 *)(puVar8 + 0x10) = 0;
          puVar8[1] = 0;
        }
        else {
          growOp3(lVar9,param_3,uVar11 + uVar13,uVar2,iVar12);
        }
        plVar10 = (long *)param_1[2];
        piVar3 = (int *)sqlite3KeyInfoOfIndex(param_1,lVar6);
        if (piVar3 != (int *)0x0) {
          if (*(char *)(*plVar10 + 99) == '\0') {
            lVar4 = plVar10[0x12] + (long)(int)plVar10[0x13] * 0x18;
            *(undefined1 *)(lVar4 + -0x17) = 0xf7;
            *(int **)(lVar4 + -8) = piVar3;
          }
          else if ((*(long *)(*plVar10 + 0x2f8) == 0) &&
                  (iVar5 = *piVar3, *piVar3 = iVar5 + -1, iVar5 + -1 == 0)) {
            lVar4 = *(long *)(piVar3 + 4);
            if (lVar4 == 0) {
LAB_010d7080:
              if (sqlite3Config != 0) {
                iVar5 = (*DAT_01118580)(piVar3);
                sqlite3Stat = sqlite3Stat - iVar5;
                DAT_0111a540 = DAT_0111a540 + -1;
              }
              (*DAT_01118570)(piVar3);
            }
            else if (*(long *)(lVar4 + 0x2f8) == 0) {
              if (*(int **)(lVar4 + 0x1e8) <= piVar3) goto LAB_010d7080;
              if (piVar3 < *(int **)(lVar4 + 0x1d8)) {
                if (piVar3 < *(int **)(lVar4 + 0x1e0)) goto LAB_010d7080;
                uVar7 = *(undefined8 *)(lVar4 + 0x1c0);
                *(int **)(lVar4 + 0x1c0) = piVar3;
                *(undefined8 *)piVar3 = uVar7;
              }
              else {
                uVar7 = *(undefined8 *)(lVar4 + 0x1d0);
                *(int **)(lVar4 + 0x1d0) = piVar3;
                *(undefined8 *)piVar3 = uVar7;
              }
            }
            else {
              measureAllocationSize(lVar4,piVar3);
            }
          }
        }
        if (0 < (int)*(uint *)(lVar9 + 0x98)) {
          *(ushort *)(*(long *)(lVar9 + 0x90) + (ulong)*(uint *)(lVar9 + 0x98) * 0x18 + -0x16) =
               param_4 & 0xff;
        }
      }
      lVar6 = *(long *)(lVar6 + 0x28);
      uVar13 = uVar13 + 1;
    } while (lVar6 != 0);
    uVar11 = uVar11 + (int)uVar13;
  }
  if (*(int *)((long)param_1 + 0x34) < (int)uVar11) {
    *(uint *)((long)param_1 + 0x34) = uVar11;
  }
LAB_010d7124:
  return uVar13 & 0xffffffff;
}

