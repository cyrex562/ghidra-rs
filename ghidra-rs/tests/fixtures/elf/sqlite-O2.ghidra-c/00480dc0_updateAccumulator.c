
void updateAccumulator(long *param_1,int param_2,undefined1 *param_3,undefined1 *param_4)

{
  byte bVar1;
  long *plVar2;
  undefined8 uVar3;
  undefined4 uVar4;
  int iVar5;
  long lVar6;
  long lVar7;
  undefined1 *puVar8;
  undefined1 *puVar9;
  undefined1 *extraout_RDX;
  int *piVar10;
  long lVar11;
  int iVar12;
  int iVar13;
  int iVar14;
  long *plVar15;
  int local_58;
  uint local_54;
  int local_48;
  ushort local_40;
  
  plVar2 = (long *)param_1[2];
  *param_3 = 1;
  if (*(int *)(param_3 + 0x38) < 1) {
LAB_004811d6:
    if ((*(int *)(param_3 + 0x2c) != 0) && (param_2 != 0)) {
      iVar5 = (int)plVar2[0x13];
      if (iVar5 < *(int *)((long)plVar2 + 0x9c)) goto LAB_00481201;
LAB_00481357:
      iVar5 = growOp3(plVar2,0x12,param_2,0,0);
      goto LAB_00481238;
    }
    if (*(int *)(param_3 + 0x2c) < 1) {
      *param_3 = 0;
      return;
    }
    lVar11 = *(long *)(param_3 + 0x20);
    iVar5 = 0;
  }
  else {
    iVar5 = 0;
    plVar15 = *(long **)(param_3 + 0x30);
    local_48 = 0;
    puVar8 = param_4;
    puVar9 = param_3;
    do {
      lVar11 = *plVar15;
      piVar10 = *(int **)(lVar11 + 0x20);
      if ((*(byte *)(lVar11 + 7) & 1) == 0) {
        if (piVar10 != (int *)0x0) {
          iVar14 = *piVar10;
          local_58 = sqlite3GetTempRange(param_1,iVar14,puVar9,puVar8,1);
          sqlite3ExprCodeExprList_isra_0();
          iVar13 = *(int *)((long)plVar15 + 0x14);
          if (-1 < iVar13) {
LAB_00480e59:
            local_54 = *(int *)((long)param_1 + 0x44) - 1;
            *(uint *)((long)param_1 + 0x44) = local_54;
            goto LAB_00480e66;
          }
          local_54 = 0;
          goto LAB_00480e82;
        }
        local_58 = 0;
        iVar14 = 0;
        local_40 = 0;
        local_54 = 0;
        iVar13 = 0;
        if ((*(byte *)(plVar15[1] + 4) & 0x20) != 0) goto LAB_00481068;
      }
      else {
        uVar3 = *(undefined8 *)(*(long *)(lVar11 + 0x40) + 0x48);
        if (((*(int *)(param_3 + 0x2c) != 0) && ((*(byte *)(plVar15[1] + 4) & 0x20) != 0)) &&
           (param_2 != 0)) {
          if (local_48 == 0) {
            local_48 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = local_48;
          }
          sqlite3VdbeAddOp3(plVar2,0x4e,param_2,local_48,0);
        }
        local_54 = *(int *)((long)param_1 + 0x44) - 1;
        *(uint *)((long)param_1 + 0x44) = local_54;
        sqlite3ExprIfFalse(param_1,uVar3,local_54,0x10);
        if (piVar10 == (int *)0x0) {
          local_58 = 0;
          iVar14 = 0;
          local_40 = 0;
          iVar13 = 0;
          if ((*(byte *)(plVar15[1] + 4) & 0x20) == 0) goto LAB_00480e99;
        }
        else {
          iVar14 = *piVar10;
          local_58 = sqlite3GetTempRange(param_1,iVar14);
          sqlite3ExprCodeExprList_isra_0();
          iVar13 = *(int *)((long)plVar15 + 0x14);
          if (-1 < iVar13) {
            if (local_54 == 0) goto LAB_00480e59;
LAB_00480e66:
            uVar4 = codeDistinct(param_1,(int)param_4,iVar13,local_54,piVar10,local_58);
            *(undefined4 *)((long)plVar15 + 0x14) = uVar4;
          }
LAB_00480e82:
          local_40 = (ushort)iVar14 & 0xff;
          if ((*(byte *)(plVar15[1] + 4) & 0x20) == 0) goto LAB_00480e99;
          iVar13 = iVar14;
          if (0 < iVar14) {
            iVar12 = 0;
            piVar10 = piVar10 + 2;
            do {
              uVar3 = *(undefined8 *)piVar10;
              iVar12 = iVar12 + 1;
              piVar10 = piVar10 + 6;
              lVar11 = sqlite3ExprCollSeq(param_1,uVar3);
              if (lVar11 != 0) goto LAB_00481070;
            } while (iVar12 < iVar14);
          }
        }
LAB_00481068:
        iVar14 = iVar13;
        lVar11 = *(long *)(*param_1 + 0x10);
LAB_00481070:
        if ((local_48 == 0) && (local_48 = *(int *)(param_3 + 0x2c), local_48 != 0)) {
          local_48 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = local_48;
        }
        iVar13 = (int)plVar2[0x13];
        if (iVar13 < *(int *)((long)plVar2 + 0x9c)) {
          *(int *)(plVar2 + 0x13) = iVar13 + 1;
          lVar6 = (long)iVar13;
          lVar7 = plVar2[0x12];
          *(int *)(lVar7 + 4 + lVar6 * 0x18) = local_48;
          *(undefined8 *)(lVar7 + 8 + lVar6 * 0x18) = 0;
          *(undefined8 *)(lVar7 + 0x10 + lVar6 * 0x18) = 0;
          *(undefined4 *)(lVar7 + lVar6 * 0x18) = 0x53;
        }
        else {
          iVar13 = growOp3(plVar2,0x53,local_48,0,0);
        }
        sqlite3VdbeChangeP4(plVar2,iVar13,lVar11,0xfffffffe);
      }
LAB_00480e99:
      sqlite3VdbeAddOp3(plVar2,0xa0,0,local_58);
      lVar11 = plVar15[1];
      if (*(char *)(*plVar2 + 99) == '\0') {
        iVar13 = (int)plVar2[0x13];
        lVar7 = (long)iVar13 * 3 + -3;
        lVar6 = plVar2[0x12];
        *(undefined1 *)(lVar6 + 1 + lVar7 * 8) = 0xf8;
        *(long *)(lVar6 + 0x10 + lVar7 * 8) = lVar11;
      }
      else {
        if ((*(byte *)(lVar11 + 4) & 0x10) != 0) {
          sqlite3DbFreeNN();
        }
        iVar13 = (int)plVar2[0x13];
      }
      if (0 < iVar13) {
        *(ushort *)(plVar2[0x12] + ((long)iVar13 * 3 + -3) * 8 + 2) = local_40;
      }
      if (iVar14 == 1) {
        if (local_58 != 0) {
          bVar1 = *(byte *)((long)param_1 + 0x1f);
          if (bVar1 < 8) {
            *(byte *)((long)param_1 + 0x1f) = bVar1 + 1;
            *(int *)((long)param_1 + (ulong)bVar1 * 4 + 200) = local_58;
          }
        }
      }
      else if ((int)param_1[5] < iVar14) {
        *(int *)(param_1 + 5) = iVar14;
        *(int *)((long)param_1 + 0x2c) = local_58;
      }
      puVar9 = (undefined1 *)(ulong)local_54;
      if (local_54 != 0) {
        lVar11 = plVar2[3];
        if (*(int *)(lVar11 + 0x44) + *(int *)(lVar11 + 0x48) < 0) {
          resizeResolveLabel(lVar11,plVar2,~local_54);
          puVar9 = extraout_RDX;
        }
        else {
          *(int *)(*(long *)(lVar11 + 0x50) + (long)(int)~local_54 * 4) = iVar13;
        }
      }
      iVar5 = iVar5 + 1;
      plVar15 = plVar15 + 4;
      puVar8 = param_3;
    } while (iVar5 < *(int *)(param_3 + 0x38));
    if (local_48 == 0) goto LAB_004811d6;
    iVar5 = (int)plVar2[0x13];
    param_2 = local_48;
    if (*(int *)((long)plVar2 + 0x9c) <= iVar5) goto LAB_00481357;
LAB_00481201:
    *(int *)(plVar2 + 0x13) = iVar5 + 1;
    lVar7 = (long)iVar5;
    lVar11 = plVar2[0x12];
    *(int *)(lVar11 + 4 + lVar7 * 0x18) = param_2;
    *(undefined8 *)(lVar11 + 8 + lVar7 * 0x18) = 0;
    *(undefined8 *)(lVar11 + 0x10 + lVar7 * 0x18) = 0;
    *(undefined4 *)(lVar11 + lVar7 * 0x18) = 0x12;
LAB_00481238:
    if (*(int *)(param_3 + 0x2c) < 1) goto LAB_00481277;
    lVar11 = *(long *)(param_3 + 0x20);
  }
  iVar13 = 0;
  do {
    if (param_1[2] != 0) {
      sqlite3ExprCode_part_0(param_1,*(undefined8 *)(lVar11 + 8),*(undefined4 *)(lVar11 + 0x14));
    }
    iVar13 = iVar13 + 1;
    lVar11 = lVar11 + 0x20;
  } while (iVar13 < *(int *)(param_3 + 0x2c));
LAB_00481277:
  *param_3 = 0;
  if (iVar5 == 0) {
    return;
  }
  iVar13 = (int)plVar2[0x13] + -1;
  if (iVar13 == iVar5) {
    *(int *)(plVar2 + 0x13) = iVar5;
    return;
  }
  puVar8 = &dummy_68;
  if (-1 < iVar5) {
    iVar13 = iVar5;
  }
  if (*(char *)(*plVar2 + 99) == '\0') {
    puVar8 = (undefined1 *)(plVar2[0x12] + (long)iVar13 * 0x18);
  }
  *(int *)(puVar8 + 8) = (int)plVar2[0x13];
  return;
}

