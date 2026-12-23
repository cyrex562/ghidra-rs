
void whereIndexExprTrans(long param_1,undefined4 param_2,undefined4 param_3,undefined8 *param_4)

{
  undefined8 *puVar1;
  byte bVar2;
  ushort uVar3;
  short sVar4;
  int iVar5;
  usize uVar6;
  long lVar7;
  byte *pbVar8;
  int *piVar9;
  char *pcVar10;
  int iVar11;
  c_char *pcVar12;
  long lVar13;
  ulong uVar14;
  long *plVar15;
  long local_e8;
  undefined4 local_e0;
  undefined4 uStack_dc;
  undefined4 local_d8;
  int local_d4;
  undefined8 *local_d0;
  undefined8 uStack_c8;
  undefined8 local_c0;
  code *pcStack_b8;
  undefined8 uStack_b0;
  undefined8 uStack_a8;
  undefined8 local_a0;
  long *plStack_98;
  undefined1 auStack_90 [8];
  code *local_88;
  code *pcStack_80;
  short local_6c;
  undefined4 local_68;
  
  lVar7 = *(long *)(param_1 + 0x50);
  if ((lVar7 != 0) || ((*(ushort *)(param_1 + 99) >> 10 & 1) != 0)) {
    plStack_98 = &local_e8;
    local_a0 = 0;
    lVar13 = *(long *)(param_1 + 0x18);
    pcStack_b8 = (code *)0x0;
    local_c0 = 0;
    uStack_a8 = 0;
    uStack_b0 = 0;
    uStack_c8 = *(undefined8 *)*param_4;
    if (*(short *)(param_1 + 0x60) != 0) {
      uVar14 = 0;
      local_e0 = param_2;
      uStack_dc = param_3;
      local_d0 = param_4;
      do {
        sVar4 = *(short *)(*(long *)(param_1 + 8) + uVar14 * 2);
        if (sVar4 == -2) {
          local_6c = 1;
          local_e8 = *(long *)(lVar7 + 8 + uVar14 * 0x18);
          local_68 = 0;
          local_88 = exprNodeIsConstant;
          pcStack_80 = sqlite3SelectWalkFail;
          if ((local_e8 != 0) && (walkExpr(auStack_90), local_6c == 0)) {
            pcStack_b8 = whereIndexExprTransNode;
LAB_010d14e8:
            local_d8 = (undefined4)uVar14;
            if (param_4[4] != 0) {
              walkExpr(&local_c0);
            }
            piVar9 = (int *)param_4[2];
            if ((piVar9 != (int *)0x0) && (iVar11 = *piVar9, 0 < iVar11)) {
              plVar15 = (long *)(piVar9 + 2);
              for (; ((*plVar15 == 0 || (iVar5 = walkExpr(&local_c0), iVar5 == 0)) && (1 < iVar11));
                  iVar11 = iVar11 + -1) {
                plVar15 = plVar15 + 3;
              }
            }
            piVar9 = (int *)param_4[3];
            if ((piVar9 != (int *)0x0) && (iVar11 = *piVar9, 0 < iVar11)) {
              plVar15 = (long *)(piVar9 + 2);
              for (; ((*plVar15 == 0 || (iVar5 = walkExpr(&local_c0), iVar5 == 0)) && (1 < iVar11));
                  iVar11 = iVar11 + -1) {
                plVar15 = plVar15 + 3;
              }
            }
          }
        }
        else if (-1 < sVar4) {
          puVar1 = (undefined8 *)(*(long *)(lVar13 + 8) + (long)(int)sVar4 * 0x10);
          uVar3 = *(ushort *)((long)puVar1 + 0xe);
          if ((uVar3 >> 5 & 1) != 0) {
            if ((uVar3 >> 9 & 1) != 0) {
              if ((uVar3 >> 9 & 1) == 0) {
                pbVar8 = (byte *)0x0;
              }
              else {
                pcVar12 = (c_char *)*puVar1;
                uVar6 = strlen(pcVar12);
                pcVar12 = pcVar12 + uVar6;
                if ((uVar3 >> 2 & 1) != 0) {
                  uVar6 = strlen(pcVar12 + 1);
                  pcVar12 = pcVar12 + uVar6 + 1;
                }
                pbVar8 = pcVar12 + 1;
              }
              pcVar10 = "BINARY";
              do {
                bVar2 = *pbVar8;
                if (bVar2 == *pcVar10) {
                  if (bVar2 == 0) break;
                }
                else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[(byte)*pcVar10])
                goto LAB_010d13ec;
                pbVar8 = pbVar8 + 1;
                pcVar10 = pcVar10 + 1;
              } while( true );
            }
            pcStack_b8 = whereIndexExprTransColumn;
            local_d4 = (int)sVar4;
            goto LAB_010d14e8;
          }
        }
LAB_010d13ec:
        uVar14 = uVar14 + 1;
      } while (uVar14 < *(ushort *)(param_1 + 0x60));
    }
  }
  return;
}

