
void FUN_1400b8610(undefined **param_1,uint *param_2,longlong param_3,longlong param_4,byte *param_5
                  ,longlong param_6,uint *param_7,int param_8)

{
  int *piVar1;
  undefined8 *puVar2;
  short sVar3;
  short sVar4;
  uint uVar5;
  int iVar6;
  longlong *plVar7;
  byte *pbVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  uint uVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  longlong lVar17;
  char *pcVar18;
  longlong *plVar19;
  ulonglong uVar20;
  int *piVar21;
  longlong lVar22;
  undefined *puVar23;
  undefined **ppuVar24;
  undefined *puVar25;
  undefined1 *puVar26;
  longlong *plVar27;
  undefined1 uVar28;
  char cVar29;
  longlong lVar30;
  longlong *plVar31;
  int iVar32;
  uint uVar33;
  int iVar34;
  
  puVar23 = *param_1;
  plVar7 = (longlong *)param_1[2];
  for (plVar31 = *(longlong **)(param_3 + 0x50); plVar31 != (longlong *)0x0;
      plVar31 = (longlong *)plVar31[5]) {
    if ((undefined *)*plVar31 == puVar23) goto LAB_1400b8660;
  }
  plVar31 = (longlong *)0x0;
LAB_1400b8660:
  sVar3 = *(short *)(param_3 + 0x36);
  iVar34 = sVar3 + 2;
  uVar5 = param_2[0x13];
  iVar16 = *(int *)((longlong)param_1 + 0x34);
  *(int *)((longlong)param_1 + 0x34) = iVar16 + 1;
  iVar14 = (int)plVar7[0x13];
  if (iVar14 < *(int *)((longlong)plVar7 + 0x9c)) {
    lVar17 = (longlong)iVar14;
    *(int *)(plVar7 + 0x13) = iVar14 + 1;
    lVar30 = plVar7[0x12];
    *(undefined4 *)(lVar30 + lVar17 * 0x18) = 0x73;
    *(int *)(lVar30 + 4 + lVar17 * 0x18) = iVar16;
    *(int *)(lVar30 + 8 + lVar17 * 0x18) = iVar34;
    *(undefined4 *)(lVar30 + 0xc + lVar17 * 0x18) = 0;
    *(undefined8 *)(lVar30 + 0x10 + lVar17 * 0x18) = 0;
  }
  else {
    iVar14 = FUN_1400535b0((longlong)plVar7,0x73,iVar16,iVar34,0);
  }
  iVar15 = *(int *)(param_1 + 7);
  iVar9 = iVar15 + 1;
  iVar10 = iVar15 + iVar34;
  *(int *)(param_1 + 7) = iVar10;
  if (1 < (int)*param_2) {
    if ((*(byte *)(param_3 + 0x30) & 0x80) == 0) {
      if (param_5 == (byte *)0x0) {
        pcVar18 = (char *)FUN_14001cfd0((longlong)*param_1,0x48);
        if (pcVar18 == (char *)0x0) {
          lVar30 = 0;
          pcVar18 = (char *)0x0;
        }
        else {
          pcVar18[0] = '\0';
          pcVar18[1] = '\0';
          pcVar18[2] = '\0';
          pcVar18[3] = '\0';
          pcVar18[4] = '\0';
          pcVar18[5] = '\0';
          pcVar18[6] = '\0';
          pcVar18[7] = '\0';
          pcVar18[8] = '\0';
          pcVar18[9] = '\0';
          pcVar18[10] = '\0';
          pcVar18[0xb] = '\0';
          pcVar18[0xc] = '\0';
          pcVar18[0xd] = '\0';
          pcVar18[0xe] = '\0';
          pcVar18[0xf] = '\0';
          pcVar18[0x30] = '\0';
          pcVar18[0x31] = '\0';
          pcVar18[0x32] = '\0';
          pcVar18[0x33] = '\0';
          pcVar18[0x34] = '\0';
          pcVar18[0x35] = '\0';
          pcVar18[0x36] = '\0';
          pcVar18[0x37] = '\0';
          pcVar18[0x38] = '\0';
          pcVar18[0x39] = '\0';
          pcVar18[0x3a] = '\0';
          pcVar18[0x3b] = '\0';
          pcVar18[0x3c] = '\0';
          pcVar18[0x3d] = '\0';
          pcVar18[0x3e] = '\0';
          pcVar18[0x3f] = '\0';
          pcVar18[0x20] = '\0';
          pcVar18[0x21] = '\0';
          pcVar18[0x22] = '\0';
          pcVar18[0x23] = '\0';
          pcVar18[0x24] = '\0';
          pcVar18[0x25] = '\0';
          pcVar18[0x26] = '\0';
          pcVar18[0x27] = '\0';
          pcVar18[0x28] = '\0';
          pcVar18[0x29] = '\0';
          pcVar18[0x2a] = '\0';
          pcVar18[0x2b] = '\0';
          pcVar18[0x2c] = '\0';
          pcVar18[0x2d] = '\0';
          pcVar18[0x2e] = '\0';
          pcVar18[0x2f] = '\0';
          pcVar18[0x10] = '\0';
          pcVar18[0x11] = '\0';
          pcVar18[0x12] = '\0';
          pcVar18[0x13] = '\0';
          pcVar18[0x14] = '\0';
          pcVar18[0x15] = '\0';
          pcVar18[0x16] = '\0';
          pcVar18[0x17] = '\0';
          pcVar18[0x18] = '\0';
          pcVar18[0x19] = '\0';
          pcVar18[0x1a] = '\0';
          pcVar18[0x1b] = '\0';
          pcVar18[0x1c] = '\0';
          pcVar18[0x1d] = '\0';
          pcVar18[0x1e] = '\0';
          pcVar18[0x1f] = '\0';
          pcVar18[0x40] = '\0';
          pcVar18[0x41] = '\0';
          pcVar18[0x42] = '\0';
          pcVar18[0x43] = '\0';
          pcVar18[0x44] = '\0';
          pcVar18[0x45] = '\0';
          pcVar18[0x46] = '\0';
          pcVar18[0x47] = '\0';
          *pcVar18 = 'K';
          pcVar18[0x32] = -1;
          pcVar18[0x33] = -1;
          FUN_1400bf660((longlong)pcVar18);
          if (*(int *)(*param_1 + 0x94) < *(int *)(pcVar18 + 0x28)) {
            FUN_1400117e0((longlong *)param_1);
          }
          lVar30 = 0;
        }
      }
      else {
        lVar30 = 0;
        pcVar18 = FUN_14007fd20((longlong)puVar23,(char *)param_5,0,(undefined8 *)0x0);
      }
    }
    else {
      plVar19 = (longlong *)(param_3 + 0x10);
      do {
        lVar30 = *plVar19;
        plVar19 = (longlong *)(lVar30 + 0x28);
      } while ((*(uint *)(lVar30 + 100) & 3) != 2);
      sVar4 = **(short **)(lVar30 + 8);
      lVar17 = (longlong)*(int *)(param_6 + (longlong)sVar4 * 4);
      if (lVar17 < 0) {
        pcVar18 = (char *)FUN_14001cfd0((longlong)*param_1,0x48);
        if (pcVar18 == (char *)0x0) {
          pcVar18 = (char *)0x0;
        }
        else {
          pcVar18[0] = '\0';
          pcVar18[1] = '\0';
          pcVar18[2] = '\0';
          pcVar18[3] = '\0';
          pcVar18[4] = '\0';
          pcVar18[5] = '\0';
          pcVar18[6] = '\0';
          pcVar18[7] = '\0';
          pcVar18[8] = '\0';
          pcVar18[9] = '\0';
          pcVar18[10] = '\0';
          pcVar18[0xb] = '\0';
          pcVar18[0xc] = '\0';
          pcVar18[0xd] = '\0';
          pcVar18[0xe] = '\0';
          pcVar18[0xf] = '\0';
          pcVar18[0x30] = '\0';
          pcVar18[0x31] = '\0';
          pcVar18[0x32] = '\0';
          pcVar18[0x33] = '\0';
          pcVar18[0x34] = '\0';
          pcVar18[0x35] = '\0';
          pcVar18[0x36] = '\0';
          pcVar18[0x37] = '\0';
          pcVar18[0x38] = '\0';
          pcVar18[0x39] = '\0';
          pcVar18[0x3a] = '\0';
          pcVar18[0x3b] = '\0';
          pcVar18[0x3c] = '\0';
          pcVar18[0x3d] = '\0';
          pcVar18[0x3e] = '\0';
          pcVar18[0x3f] = '\0';
          pcVar18[0x20] = '\0';
          pcVar18[0x21] = '\0';
          pcVar18[0x22] = '\0';
          pcVar18[0x23] = '\0';
          pcVar18[0x24] = '\0';
          pcVar18[0x25] = '\0';
          pcVar18[0x26] = '\0';
          pcVar18[0x27] = '\0';
          pcVar18[0x28] = '\0';
          pcVar18[0x29] = '\0';
          pcVar18[0x2a] = '\0';
          pcVar18[0x2b] = '\0';
          pcVar18[0x2c] = '\0';
          pcVar18[0x2d] = '\0';
          pcVar18[0x2e] = '\0';
          pcVar18[0x2f] = '\0';
          pcVar18[0x10] = '\0';
          pcVar18[0x11] = '\0';
          pcVar18[0x12] = '\0';
          pcVar18[0x13] = '\0';
          pcVar18[0x14] = '\0';
          pcVar18[0x15] = '\0';
          pcVar18[0x16] = '\0';
          pcVar18[0x17] = '\0';
          pcVar18[0x18] = '\0';
          pcVar18[0x19] = '\0';
          pcVar18[0x1a] = '\0';
          pcVar18[0x1b] = '\0';
          pcVar18[0x1c] = '\0';
          pcVar18[0x1d] = '\0';
          pcVar18[0x1e] = '\0';
          pcVar18[0x1f] = '\0';
          pcVar18[0x40] = '\0';
          pcVar18[0x41] = '\0';
          pcVar18[0x42] = '\0';
          pcVar18[0x43] = '\0';
          pcVar18[0x44] = '\0';
          pcVar18[0x45] = '\0';
          pcVar18[0x46] = '\0';
          pcVar18[0x47] = '\0';
          *pcVar18 = 'K';
          pcVar18[0x32] = -1;
          pcVar18[0x33] = -1;
          FUN_1400bf660((longlong)pcVar18);
          if (*(int *)(*param_1 + 0x94) < *(int *)(pcVar18 + 0x28)) {
            FUN_1400117e0((longlong *)param_1);
          }
          *(short *)(pcVar18 + 0x30) = sVar4 + 1;
        }
      }
      else {
        pcVar18 = *(char **)(param_4 + 8 + lVar17 * 0x20);
        if (pcVar18 == (char *)0x0) {
          pcVar18 = (char *)0x0;
        }
        else {
          pcVar18 = FUN_14007fd20((longlong)puVar23,pcVar18,0,(undefined8 *)0x0);
        }
      }
    }
    piVar21 = (int *)FUN_1400b0080((longlong)*param_1,pcVar18);
    if (0 < *(short *)(param_3 + 0x36)) {
      lVar17 = 0;
      do {
        lVar22 = (longlong)*(int *)(param_6 + lVar17 * 4);
        if (lVar22 < 0) {
          pcVar18 = (char *)FUN_14001cfd0((longlong)*param_1,0x48);
          if (pcVar18 != (char *)0x0) {
            pcVar18[0] = '\0';
            pcVar18[1] = '\0';
            pcVar18[2] = '\0';
            pcVar18[3] = '\0';
            pcVar18[4] = '\0';
            pcVar18[5] = '\0';
            pcVar18[6] = '\0';
            pcVar18[7] = '\0';
            pcVar18[8] = '\0';
            pcVar18[9] = '\0';
            pcVar18[10] = '\0';
            pcVar18[0xb] = '\0';
            pcVar18[0xc] = '\0';
            pcVar18[0xd] = '\0';
            pcVar18[0xe] = '\0';
            pcVar18[0xf] = '\0';
            pcVar18[0x30] = '\0';
            pcVar18[0x31] = '\0';
            pcVar18[0x32] = '\0';
            pcVar18[0x33] = '\0';
            pcVar18[0x34] = '\0';
            pcVar18[0x35] = '\0';
            pcVar18[0x36] = '\0';
            pcVar18[0x37] = '\0';
            pcVar18[0x38] = '\0';
            pcVar18[0x39] = '\0';
            pcVar18[0x3a] = '\0';
            pcVar18[0x3b] = '\0';
            pcVar18[0x3c] = '\0';
            pcVar18[0x3d] = '\0';
            pcVar18[0x3e] = '\0';
            pcVar18[0x3f] = '\0';
            pcVar18[0x20] = '\0';
            pcVar18[0x21] = '\0';
            pcVar18[0x22] = '\0';
            pcVar18[0x23] = '\0';
            pcVar18[0x24] = '\0';
            pcVar18[0x25] = '\0';
            pcVar18[0x26] = '\0';
            pcVar18[0x27] = '\0';
            pcVar18[0x28] = '\0';
            pcVar18[0x29] = '\0';
            pcVar18[0x2a] = '\0';
            pcVar18[0x2b] = '\0';
            pcVar18[0x2c] = '\0';
            pcVar18[0x2d] = '\0';
            pcVar18[0x2e] = '\0';
            pcVar18[0x2f] = '\0';
            pcVar18[0x10] = '\0';
            pcVar18[0x11] = '\0';
            pcVar18[0x12] = '\0';
            pcVar18[0x13] = '\0';
            pcVar18[0x14] = '\0';
            pcVar18[0x15] = '\0';
            pcVar18[0x16] = '\0';
            pcVar18[0x17] = '\0';
            pcVar18[0x18] = '\0';
            pcVar18[0x19] = '\0';
            pcVar18[0x1a] = '\0';
            pcVar18[0x1b] = '\0';
            pcVar18[0x1c] = '\0';
            pcVar18[0x1d] = '\0';
            pcVar18[0x1e] = '\0';
            pcVar18[0x1f] = '\0';
            pcVar18[0x40] = '\0';
            pcVar18[0x41] = '\0';
            pcVar18[0x42] = '\0';
            pcVar18[0x43] = '\0';
            pcVar18[0x44] = '\0';
            pcVar18[0x45] = '\0';
            pcVar18[0x46] = '\0';
            pcVar18[0x47] = '\0';
            *pcVar18 = 'K';
            pcVar18[0x32] = -1;
            pcVar18[0x33] = -1;
            FUN_1400bf660((longlong)pcVar18);
            if (*(int *)(*param_1 + 0x94) < *(int *)(pcVar18 + 0x28)) {
              FUN_1400117e0((longlong *)param_1);
            }
            *(short *)(pcVar18 + 0x30) = (short)lVar17 + 1;
          }
          if (piVar21 == (int *)0x0) {
            puVar25 = *param_1;
            goto LAB_1400b8ea0;
          }
          iVar14 = *piVar21;
          lVar22 = (longlong)iVar14;
          if (piVar21[1] <= iVar14) {
            puVar25 = *param_1;
            goto LAB_1400b8ebd;
          }
          *piVar21 = iVar14 + 1;
          piVar1 = piVar21 + lVar22 * 8 + 4;
          piVar1[0] = 0;
          piVar1[1] = 0;
          piVar1[2] = 0;
          piVar1[3] = 0;
          (piVar21 + lVar22 * 8 + 8)[0] = 0;
          (piVar21 + lVar22 * 8 + 8)[1] = 0;
          *(char **)(piVar21 + lVar22 * 8 + 2) = pcVar18;
        }
        else {
          pcVar18 = *(char **)(param_4 + 8 + lVar22 * 0x20);
          if (pcVar18 == (char *)0x0) {
            pcVar18 = (char *)0x0;
          }
          else {
            pcVar18 = FUN_14007fd20((longlong)puVar23,pcVar18,0,(undefined8 *)0x0);
          }
          if (piVar21 == (int *)0x0) {
            puVar25 = *param_1;
LAB_1400b8ea0:
            piVar21 = (int *)FUN_1400b0080((longlong)puVar25,pcVar18);
          }
          else {
            iVar14 = *piVar21;
            lVar22 = (longlong)iVar14;
            if (iVar14 < piVar21[1]) {
              *piVar21 = iVar14 + 1;
              piVar1 = piVar21 + lVar22 * 8 + 4;
              piVar1[0] = 0;
              piVar1[1] = 0;
              piVar1[2] = 0;
              piVar1[3] = 0;
              (piVar21 + lVar22 * 8 + 8)[0] = 0;
              (piVar21 + lVar22 * 8 + 8)[1] = 0;
              *(char **)(piVar21 + lVar22 * 8 + 2) = pcVar18;
            }
            else {
              puVar25 = *param_1;
LAB_1400b8ebd:
              piVar21 = FUN_1400b0150((longlong)puVar25,piVar21,pcVar18);
            }
          }
        }
        lVar17 = lVar17 + 1;
      } while (lVar17 < *(short *)(param_3 + 0x36));
    }
    FUN_1400b9700(param_1,iVar16,lVar30,piVar21,(int *)param_2,(char *)param_7);
    if (piVar21 != (int *)0x0) {
      FUN_140055d40((longlong)puVar23,piVar21);
    }
    plVar19 = (longlong *)0x0;
    goto LAB_1400b8f0b;
  }
  iVar11 = iVar10 + 2;
  *(int *)(param_1 + 7) = iVar11;
  plVar19 = FUN_140091ff0(param_1,param_2,param_7,(int *)0x0,(int *)0x0,4,0);
  if (plVar19 == (longlong *)0x0) {
    return;
  }
  if (0 < *(short *)(param_3 + 0x36)) {
    uVar33 = iVar15 + 3;
    lVar30 = 0;
    do {
      lVar17 = (longlong)*(int *)(param_6 + lVar30 * 4);
      if (lVar17 < 0) {
        iVar12 = (int)plVar7[0x13];
        lVar17 = (longlong)iVar12;
        iVar32 = (int)lVar30;
        if (iVar12 < *(int *)((longlong)plVar7 + 0x9c)) {
          *(int *)(plVar7 + 0x13) = iVar12 + 1;
          lVar22 = plVar7[0x12];
          *(undefined4 *)(lVar22 + lVar17 * 0x18) = 0xac;
          *(uint *)(lVar22 + 4 + lVar17 * 0x18) = uVar5;
          *(int *)(lVar22 + 8 + lVar17 * 0x18) = iVar32;
          *(uint *)(lVar22 + 0xc + lVar17 * 0x18) = iVar32 + uVar33;
          *(undefined8 *)(lVar22 + 0x10 + lVar17 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar7,0xac,uVar5,iVar32,iVar32 + uVar33);
        }
        if (0 < (longlong)(int)plVar7[0x13]) {
          *(undefined2 *)(plVar7[0x12] + -0x16 + (longlong)(int)plVar7[0x13] * 0x18) = 1;
        }
      }
      else if (param_1[2] != (undefined *)0x0) {
        pbVar8 = *(byte **)(param_4 + 8 + lVar17 * 0x20);
        iVar32 = (int)(lVar30 + (ulonglong)uVar33);
        uVar20 = FUN_140074a40((ulonglong *)param_1,pbVar8,lVar30 + (ulonglong)uVar33 & 0xffffffff);
        iVar12 = (int)uVar20;
        if (iVar32 != iVar12) {
          if ((pbVar8 == (byte *)0x0) || (uVar28 = 0x4e, (pbVar8[6] & 0x20) == 0)) {
            uVar28 = 0x4f;
          }
          puVar23 = param_1[2];
          iVar6 = *(int *)(puVar23 + 0x98);
          lVar17 = (longlong)iVar6;
          if (iVar6 < *(int *)(puVar23 + 0x9c)) {
            *(int *)(puVar23 + 0x98) = iVar6 + 1;
            lVar22 = *(longlong *)(puVar23 + 0x90);
            *(undefined1 *)(lVar22 + lVar17 * 0x18) = uVar28;
            *(undefined2 *)(lVar22 + 2 + lVar17 * 0x18) = 0;
            *(int *)(lVar22 + 4 + lVar17 * 0x18) = iVar12;
            *(int *)(lVar22 + 8 + lVar17 * 0x18) = iVar32;
            *(undefined4 *)(lVar22 + 0xc + lVar17 * 0x18) = 0;
            *(undefined8 *)(lVar22 + 0x10 + lVar17 * 0x18) = 0;
            *(undefined1 *)(lVar22 + 1 + lVar17 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)puVar23,uVar28,iVar12,iVar32,0);
          }
        }
      }
      lVar30 = lVar30 + 1;
    } while (lVar30 < *(short *)(param_3 + 0x36));
  }
  if ((*(byte *)(param_3 + 0x30) & 0x80) == 0) {
    iVar12 = (int)plVar7[0x13];
    lVar30 = (longlong)iVar12;
    if (iVar12 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar12 + 1;
      lVar17 = plVar7[0x12];
      *(undefined4 *)(lVar17 + lVar30 * 0x18) = 0x85;
      *(uint *)(lVar17 + 4 + lVar30 * 0x18) = uVar5;
      *(int *)(lVar17 + 8 + lVar30 * 0x18) = iVar9;
      *(undefined4 *)(lVar17 + 0xc + lVar30 * 0x18) = 0;
      *(undefined8 *)(lVar17 + 0x10 + lVar30 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x85,uVar5,iVar9,0);
    }
    uVar33 = iVar15 + 2;
    if (param_5 == (byte *)0x0) {
      iVar15 = (int)plVar7[0x13];
      lVar30 = (longlong)iVar15;
      if (iVar15 < *(int *)((longlong)plVar7 + 0x9c)) {
        *(int *)(plVar7 + 0x13) = iVar15 + 1;
        lVar17 = plVar7[0x12];
        *(undefined4 *)(lVar17 + lVar30 * 0x18) = 0x85;
        *(uint *)(lVar17 + 4 + lVar30 * 0x18) = uVar5;
        *(uint *)(lVar17 + 8 + lVar30 * 0x18) = uVar33;
        *(undefined4 *)(lVar17 + 0xc + lVar30 * 0x18) = 0;
        *(undefined8 *)(lVar17 + 0x10 + lVar30 * 0x18) = 0;
      }
      else {
        cVar29 = -0x7b;
        plVar27 = plVar7;
        uVar13 = uVar5;
LAB_1400b931d:
        FUN_1400535b0((longlong)plVar27,cVar29,uVar13,uVar33,0);
      }
    }
    else if (param_1[2] != (undefined *)0x0) {
      uVar20 = FUN_140074a40((ulonglong *)param_1,param_5,(ulonglong)uVar33);
      uVar13 = (uint)uVar20;
      if (uVar13 != uVar33) {
        cVar29 = ((param_5[6] & 0x20) == 0) + 'N';
        plVar27 = (longlong *)param_1[2];
        iVar15 = (int)plVar27[0x13];
        lVar30 = (longlong)iVar15;
        if (*(int *)((longlong)plVar27 + 0x9c) <= iVar15) {
          goto LAB_1400b931d;
        }
        *(int *)(plVar27 + 0x13) = iVar15 + 1;
        lVar17 = plVar27[0x12];
        *(char *)(lVar17 + lVar30 * 0x18) = cVar29;
        *(undefined2 *)(lVar17 + 2 + lVar30 * 0x18) = 0;
        *(uint *)(lVar17 + 4 + lVar30 * 0x18) = uVar13;
        *(uint *)(lVar17 + 8 + lVar30 * 0x18) = uVar33;
        *(undefined4 *)(lVar17 + 0xc + lVar30 * 0x18) = 0;
        *(undefined8 *)(lVar17 + 0x10 + lVar30 * 0x18) = 0;
        *(undefined1 *)(lVar17 + 1 + lVar30 * 0x18) = 0;
      }
    }
  }
  else {
    plVar27 = (longlong *)(param_3 + 0x10);
    do {
      lVar30 = *plVar27;
      plVar27 = (longlong *)(lVar30 + 0x28);
    } while ((*(uint *)(lVar30 + 100) & 3) != 2);
    iVar32 = (int)**(short **)(lVar30 + 8);
    iVar12 = (int)plVar7[0x13];
    lVar30 = (longlong)iVar12;
    if (iVar12 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar12 + 1;
      lVar17 = plVar7[0x12];
      *(undefined4 *)(lVar17 + lVar30 * 0x18) = 0xac;
      *(uint *)(lVar17 + 4 + lVar30 * 0x18) = uVar5;
      *(int *)(lVar17 + 8 + lVar30 * 0x18) = iVar32;
      *(int *)(lVar17 + 0xc + lVar30 * 0x18) = iVar9;
      *(undefined8 *)(lVar17 + 0x10 + lVar30 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0xac,uVar5,iVar32,iVar9);
    }
    iVar32 = iVar15 + iVar32 + 3;
    iVar12 = (int)plVar7[0x13];
    lVar30 = (longlong)iVar12;
    if (iVar12 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar12 + 1;
      lVar17 = plVar7[0x12];
      *(undefined4 *)(lVar17 + lVar30 * 0x18) = 0x4f;
      *(int *)(lVar17 + 4 + lVar30 * 0x18) = iVar32;
      *(int *)(lVar17 + 8 + lVar30 * 0x18) = iVar15 + 2;
      *(undefined4 *)(lVar17 + 0xc + lVar30 * 0x18) = 0;
      *(undefined8 *)(lVar17 + 0x10 + lVar30 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x4f,iVar32,iVar15 + 2,0);
    }
  }
  if (*(char *)((longlong)plVar19 + 0x42) != '\0') {
    if (*(char *)(*plVar7 + 99) == '\0') {
      lVar30 = plVar7[0x12];
      lVar17 = (longlong)iVar14;
      FUN_14002fc30(*plVar7,(int)*(char *)(lVar30 + 1 + lVar17 * 0x18),
                    *(longlong **)(lVar30 + 0x10 + lVar17 * 0x18));
      *(undefined8 *)(lVar30 + 0x10 + lVar17 * 0x18) = 0;
      *(undefined2 *)(lVar30 + lVar17 * 0x18) = 0xb3;
    }
    iVar16 = (int)plVar7[0x13];
    lVar30 = (longlong)iVar16;
    if (iVar16 < *(int *)((longlong)plVar7 + 0x9c)) {
      *(int *)(plVar7 + 0x13) = iVar16 + 1;
      lVar17 = plVar7[0x12];
      *(undefined4 *)(lVar17 + lVar30 * 0x18) = 0x78;
      *(uint *)(lVar17 + 4 + lVar30 * 0x18) = uVar5;
      puVar2 = (undefined8 *)(lVar17 + 8 + lVar30 * 0x18);
      *puVar2 = 0;
      puVar2[1] = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar7,0x78,uVar5,0,0);
    }
    ppuVar24 = (undefined **)param_1[0x14];
    if ((undefined **)param_1[0x14] == (undefined **)0x0) {
      ppuVar24 = param_1;
    }
    iVar16 = *(int *)(ppuVar24 + 0x22);
    if (0 < (longlong)iVar16) {
      lVar30 = 0;
      do {
        if (param_3 == *(longlong *)(ppuVar24[0x2d] + lVar30 * 8)) goto LAB_1400b95e1;
        lVar30 = lVar30 + 1;
      } while (iVar16 != lVar30);
    }
    puVar23 = (undefined *)FUN_140002de0((longlong)ppuVar24[0x2d],(longlong)(iVar16 * 8 + 8));
    if (puVar23 == (undefined *)0x0) {
      puVar23 = *ppuVar24;
      if ((puVar23[99] == '\0') && (puVar23[100] == '\0')) {
        puVar23[99] = 1;
        if (0 < *(int *)(puVar23 + 0xe4)) {
          *(undefined4 *)(puVar23 + 0x198) = 1;
        }
        *(int *)(puVar23 + 0x1a0) = *(int *)(puVar23 + 0x1a0) + 1;
        *(undefined2 *)(puVar23 + 0x1a4) = 0;
        if (*(longlong *)(puVar23 + 0x160) != 0) {
          *(undefined4 *)(*(longlong *)(puVar23 + 0x160) + 0x18) = 7;
        }
      }
    }
    else {
      ppuVar24[0x2d] = puVar23;
      iVar16 = *(int *)(ppuVar24 + 0x22);
      *(int *)(ppuVar24 + 0x22) = iVar16 + 1;
      *(longlong *)(puVar23 + (longlong)iVar16 * 8) = param_3;
    }
LAB_1400b95e1:
    iVar16 = (int)plVar7[0x13];
    if (iVar16 < *(int *)((longlong)plVar7 + 0x9c)) {
      lVar17 = (longlong)iVar16;
      *(int *)(plVar7 + 0x13) = iVar16 + 1;
      lVar30 = plVar7[0x12];
      *(undefined8 *)(lVar30 + lVar17 * 0x18) = 10;
      *(int *)(lVar30 + 8 + lVar17 * 0x18) = iVar34;
      *(int *)(lVar30 + 0xc + lVar17 * 0x18) = iVar9;
      *(undefined8 *)(lVar30 + 0x10 + lVar17 * 0x18) = 0;
    }
    else {
      iVar16 = FUN_1400535b0((longlong)plVar7,10,0,iVar34,iVar9);
    }
    if (*(char *)(*plVar7 + 99) == '\0') {
      if (iVar16 < 0) {
        iVar16 = (int)plVar7[0x13] + -1;
      }
      lVar30 = plVar7[0x12] + (longlong)iVar16 * 0x18;
      if (*(char *)(plVar7[0x12] + 1 + (longlong)iVar16 * 0x18) == '\0') {
        if (plVar31 != (longlong *)0x0) {
          *(longlong **)(lVar30 + 0x10) = plVar31;
          *(undefined1 *)(lVar30 + 1) = 0xf4;
          *(int *)(plVar31 + 3) = (int)plVar31[3] + 1;
        }
      }
      else {
        FUN_1400537b0(plVar7,lVar30,plVar31,0xfffffff4);
      }
    }
    if (0 < (longlong)(int)plVar7[0x13]) {
      iVar16 = 2;
      if (param_8 != 0xb) {
        iVar16 = param_8;
      }
      *(short *)(plVar7[0x12] + -0x16 + (longlong)(int)plVar7[0x13] * 0x18) = (short)iVar16;
    }
    ppuVar24 = (undefined **)param_1[0x14];
    if ((undefined **)param_1[0x14] == (undefined **)0x0) {
      ppuVar24 = param_1;
    }
    *(undefined1 *)((longlong)ppuVar24 + 0x21) = 1;
    FUN_140096800(plVar19);
    return;
  }
  iVar10 = iVar10 + 1;
  ppuVar24 = (undefined **)param_1[0x14];
  if ((undefined **)param_1[0x14] == (undefined **)0x0) {
    ppuVar24 = param_1;
  }
  *(undefined1 *)(ppuVar24 + 4) = 1;
  iVar14 = (int)plVar7[0x13];
  lVar30 = (longlong)iVar14;
  if (iVar14 < *(int *)((longlong)plVar7 + 0x9c)) {
    *(int *)(plVar7 + 0x13) = iVar14 + 1;
    lVar17 = plVar7[0x12];
    *(undefined4 *)(lVar17 + lVar30 * 0x18) = 0x5f;
    *(int *)(lVar17 + 4 + lVar30 * 0x18) = iVar9;
    *(int *)(lVar17 + 8 + lVar30 * 0x18) = iVar34;
    *(int *)(lVar17 + 0xc + lVar30 * 0x18) = iVar10;
    *(undefined8 *)(lVar17 + 0x10 + lVar30 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar7,0x5f,iVar9,iVar34,iVar10);
  }
  iVar14 = (int)plVar7[0x13];
  lVar30 = (longlong)iVar14;
  if (iVar14 < *(int *)((longlong)plVar7 + 0x9c)) {
    *(int *)(plVar7 + 0x13) = iVar14 + 1;
    lVar17 = plVar7[0x12];
    *(undefined4 *)(lVar17 + lVar30 * 0x18) = 0x7d;
    *(int *)(lVar17 + 4 + lVar30 * 0x18) = iVar16;
    *(int *)(lVar17 + 8 + lVar30 * 0x18) = iVar11;
    *(undefined4 *)(lVar17 + 0xc + lVar30 * 0x18) = 0;
    *(undefined8 *)(lVar17 + 0x10 + lVar30 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar7,0x7d,iVar16,iVar11,0);
  }
  iVar14 = (int)plVar7[0x13];
  lVar30 = (longlong)iVar14;
  if (iVar14 < *(int *)((longlong)plVar7 + 0x9c)) {
    *(int *)(plVar7 + 0x13) = iVar14 + 1;
    lVar17 = plVar7[0x12];
    *(undefined4 *)(lVar17 + lVar30 * 0x18) = 0x7e;
    *(int *)(lVar17 + 4 + lVar30 * 0x18) = iVar16;
    *(int *)(lVar17 + 8 + lVar30 * 0x18) = iVar10;
    *(int *)(lVar17 + 0xc + lVar30 * 0x18) = iVar11;
    *(undefined8 *)(lVar17 + 0x10 + lVar30 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar7,0x7e,iVar16,iVar10,iVar11);
  }
LAB_1400b8f0b:
  if (*param_2 == 1) {
    FUN_140096800(plVar19);
  }
  iVar14 = (int)plVar7[0x13];
  if (iVar14 < *(int *)((longlong)plVar7 + 0x9c)) {
    lVar17 = (longlong)iVar14;
    *(int *)(plVar7 + 0x13) = iVar14 + 1;
    lVar30 = plVar7[0x12];
    *(undefined4 *)(lVar30 + lVar17 * 0x18) = 0x26;
    *(int *)(lVar30 + 4 + lVar17 * 0x18) = iVar16;
    puVar2 = (undefined8 *)(lVar30 + 8 + lVar17 * 0x18);
    *puVar2 = 0;
    puVar2[1] = 0;
  }
  else {
    iVar14 = FUN_1400535b0((longlong)plVar7,0x26,iVar16,0,0);
  }
  if (-2 < sVar3) {
    iVar15 = 0;
    do {
      iVar10 = (int)plVar7[0x13];
      lVar30 = (longlong)iVar10;
      if (iVar10 < *(int *)((longlong)plVar7 + 0x9c)) {
        *(int *)(plVar7 + 0x13) = iVar10 + 1;
        lVar17 = plVar7[0x12];
        *(undefined4 *)(lVar17 + lVar30 * 0x18) = 0x5c;
        *(int *)(lVar17 + 4 + lVar30 * 0x18) = iVar16;
        *(int *)(lVar17 + 8 + lVar30 * 0x18) = iVar15;
        *(int *)(lVar17 + 0xc + lVar30 * 0x18) = iVar9 + iVar15;
        *(undefined8 *)(lVar17 + 0x10 + lVar30 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar7,0x5c,iVar16,iVar15,iVar9 + iVar15);
      }
      iVar15 = iVar15 + 1;
    } while (iVar34 != iVar15);
  }
  ppuVar24 = (undefined **)param_1[0x14];
  if ((undefined **)param_1[0x14] == (undefined **)0x0) {
    ppuVar24 = param_1;
  }
  iVar15 = *(int *)(ppuVar24 + 0x22);
  if (0 < (longlong)iVar15) {
    lVar30 = 0;
    do {
      if (param_3 == *(longlong *)(ppuVar24[0x2d] + lVar30 * 8)) goto LAB_1400b90ad;
      lVar30 = lVar30 + 1;
    } while (iVar15 != lVar30);
  }
  puVar23 = (undefined *)FUN_140002de0((longlong)ppuVar24[0x2d],(longlong)(iVar15 * 8 + 8));
  if (puVar23 == (undefined *)0x0) {
    puVar23 = *ppuVar24;
    if ((puVar23[99] == '\0') && (puVar23[100] == '\0')) {
      puVar23[99] = 1;
      if (0 < *(int *)(puVar23 + 0xe4)) {
        *(undefined4 *)(puVar23 + 0x198) = 1;
      }
      *(int *)(puVar23 + 0x1a0) = *(int *)(puVar23 + 0x1a0) + 1;
      *(undefined2 *)(puVar23 + 0x1a4) = 0;
      if (*(longlong *)(puVar23 + 0x160) != 0) {
        *(undefined4 *)(*(longlong *)(puVar23 + 0x160) + 0x18) = 7;
      }
    }
  }
  else {
    ppuVar24[0x2d] = puVar23;
    iVar15 = *(int *)(ppuVar24 + 0x22);
    *(int *)(ppuVar24 + 0x22) = iVar15 + 1;
    *(longlong *)(puVar23 + (longlong)iVar15 * 8) = param_3;
  }
LAB_1400b90ad:
  iVar15 = (int)plVar7[0x13];
  if (iVar15 < *(int *)((longlong)plVar7 + 0x9c)) {
    lVar17 = (longlong)iVar15;
    *(int *)(plVar7 + 0x13) = iVar15 + 1;
    lVar30 = plVar7[0x12];
    *(undefined8 *)(lVar30 + lVar17 * 0x18) = 10;
    *(int *)(lVar30 + 8 + lVar17 * 0x18) = iVar34;
    *(int *)(lVar30 + 0xc + lVar17 * 0x18) = iVar9;
    *(undefined8 *)(lVar30 + 0x10 + lVar17 * 0x18) = 0;
  }
  else {
    iVar15 = FUN_1400535b0((longlong)plVar7,10,0,iVar34,iVar9);
  }
  if (*(char *)(*plVar7 + 99) == '\0') {
    if (iVar15 < 0) {
      iVar15 = (int)plVar7[0x13] + -1;
    }
    lVar30 = plVar7[0x12] + (longlong)iVar15 * 0x18;
    if (*(char *)(plVar7[0x12] + 1 + (longlong)iVar15 * 0x18) == '\0') {
      if (plVar31 != (longlong *)0x0) {
        *(longlong **)(lVar30 + 0x10) = plVar31;
        *(undefined1 *)(lVar30 + 1) = 0xf4;
        *(int *)(plVar31 + 3) = (int)plVar31[3] + 1;
      }
    }
    else {
      FUN_1400537b0(plVar7,lVar30,plVar31,0xfffffff4);
    }
  }
  iVar34 = (int)plVar7[0x13];
  lVar30 = (longlong)iVar34;
  if (0 < lVar30) {
    iVar15 = 2;
    if (param_8 != 0xb) {
      iVar15 = param_8;
    }
    *(short *)(plVar7[0x12] + -0x16 + lVar30 * 0x18) = (short)iVar15;
  }
  ppuVar24 = (undefined **)param_1[0x14];
  if ((undefined **)param_1[0x14] == (undefined **)0x0) {
    ppuVar24 = param_1;
  }
  *(undefined1 *)((longlong)ppuVar24 + 0x21) = 1;
  if (iVar34 < *(int *)((longlong)plVar7 + 0x9c)) {
    *(int *)(plVar7 + 0x13) = iVar34 + 1;
    lVar17 = plVar7[0x12];
    *(undefined4 *)(lVar17 + lVar30 * 0x18) = 5;
    *(int *)(lVar17 + 4 + lVar30 * 0x18) = iVar16;
    *(int *)(lVar17 + 8 + lVar30 * 0x18) = iVar14 + 1;
    *(undefined4 *)(lVar17 + 0xc + lVar30 * 0x18) = 0;
    *(undefined8 *)(lVar17 + 0x10 + lVar30 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar7,5,iVar16,iVar14 + 1,0);
  }
  iVar34 = (int)plVar7[0x13];
  if (*(char *)(*plVar7 + 99) == '\0') {
    iVar15 = iVar34 + -1;
    if (-1 < iVar14) {
      iVar15 = iVar14;
    }
    puVar26 = (undefined1 *)((longlong)iVar15 * 0x18 + plVar7[0x12]);
  }
  else {
    puVar26 = &DAT_14011eb68;
  }
  *(int *)(puVar26 + 8) = iVar34;
  if (iVar34 < *(int *)((longlong)plVar7 + 0x9c)) {
    lVar17 = (longlong)iVar34;
    *(int *)(plVar7 + 0x13) = iVar34 + 1;
    lVar30 = plVar7[0x12];
    *(undefined4 *)(lVar30 + lVar17 * 0x18) = 0x78;
    *(int *)(lVar30 + 4 + lVar17 * 0x18) = iVar16;
    puVar2 = (undefined8 *)(lVar30 + 8 + lVar17 * 0x18);
    *puVar2 = 0;
    puVar2[1] = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar7,0x78,iVar16,0,0);
  }
  return;
}

