
void FUN_1400b9700(undefined **param_1,undefined4 param_2,longlong param_3,int *param_4,int *param_5
                  ,char *param_6)

{
  int *piVar1;
  char cVar2;
  short sVar3;
  int iVar4;
  undefined *puVar5;
  char *pcVar6;
  longlong lVar7;
  int *piVar8;
  byte *pbVar9;
  longlong lVar10;
  byte bVar11;
  int iVar12;
  ulonglong uVar13;
  int *piVar14;
  byte local_a8 [4];
  undefined4 local_a4;
  uint local_a0;
  undefined8 local_9c;
  undefined8 local_90;
  int *local_80;
  char *local_78;
  undefined *local_70;
  undefined4 local_64;
  longlong local_60;
  
  puVar5 = *param_1;
  local_60 = *(longlong *)(param_5 + 10);
  local_80 = FUN_14007f310((longlong)puVar5,param_5,0);
  if (param_6 == (char *)0x0) {
    local_78 = (char *)0x0;
  }
  else {
    local_78 = FUN_14007fd20((longlong)puVar5,param_6,0,(undefined8 *)0x0);
  }
  if (local_80 != (int *)0x0) {
    *(byte *)((longlong)local_80 + 0x49) = *(byte *)((longlong)local_80 + 0x49) | 1;
    local_80[0x13] = -1;
    *(int *)(*(longlong *)(local_80 + 10) + 0x2c) =
         *(int *)(*(longlong *)(local_80 + 10) + 0x2c) + -1;
    local_80[10] = 0;
    local_80[0xb] = 0;
  }
  local_70 = puVar5;
  local_64 = param_2;
  if (param_3 == 0) {
    cVar2 = *(char *)(local_60 + 0x3f);
    if (cVar2 == '\x02') {
      iVar12 = 0;
      if (*(short *)(local_60 + 0x36) < 1) {
        piVar8 = (int *)0x0;
        bVar11 = 0xe;
      }
      else {
        piVar8 = (int *)0x0;
        bVar11 = 0xe;
        do {
          pcVar6 = (char *)FUN_14001cfd0((longlong)*param_1,0x48);
          if (pcVar6 != (char *)0x0) {
            pcVar6[0] = '\0';
            pcVar6[1] = '\0';
            pcVar6[2] = '\0';
            pcVar6[3] = '\0';
            pcVar6[4] = '\0';
            pcVar6[5] = '\0';
            pcVar6[6] = '\0';
            pcVar6[7] = '\0';
            pcVar6[8] = '\0';
            pcVar6[9] = '\0';
            pcVar6[10] = '\0';
            pcVar6[0xb] = '\0';
            pcVar6[0xc] = '\0';
            pcVar6[0xd] = '\0';
            pcVar6[0xe] = '\0';
            pcVar6[0xf] = '\0';
            pcVar6[0x30] = '\0';
            pcVar6[0x31] = '\0';
            pcVar6[0x32] = '\0';
            pcVar6[0x33] = '\0';
            pcVar6[0x34] = '\0';
            pcVar6[0x35] = '\0';
            pcVar6[0x36] = '\0';
            pcVar6[0x37] = '\0';
            pcVar6[0x38] = '\0';
            pcVar6[0x39] = '\0';
            pcVar6[0x3a] = '\0';
            pcVar6[0x3b] = '\0';
            pcVar6[0x3c] = '\0';
            pcVar6[0x3d] = '\0';
            pcVar6[0x3e] = '\0';
            pcVar6[0x3f] = '\0';
            pcVar6[0x20] = '\0';
            pcVar6[0x21] = '\0';
            pcVar6[0x22] = '\0';
            pcVar6[0x23] = '\0';
            pcVar6[0x24] = '\0';
            pcVar6[0x25] = '\0';
            pcVar6[0x26] = '\0';
            pcVar6[0x27] = '\0';
            pcVar6[0x28] = '\0';
            pcVar6[0x29] = '\0';
            pcVar6[0x2a] = '\0';
            pcVar6[0x2b] = '\0';
            pcVar6[0x2c] = '\0';
            pcVar6[0x2d] = '\0';
            pcVar6[0x2e] = '\0';
            pcVar6[0x2f] = '\0';
            pcVar6[0x10] = '\0';
            pcVar6[0x11] = '\0';
            pcVar6[0x12] = '\0';
            pcVar6[0x13] = '\0';
            pcVar6[0x14] = '\0';
            pcVar6[0x15] = '\0';
            pcVar6[0x16] = '\0';
            pcVar6[0x17] = '\0';
            pcVar6[0x18] = '\0';
            pcVar6[0x19] = '\0';
            pcVar6[0x1a] = '\0';
            pcVar6[0x1b] = '\0';
            pcVar6[0x1c] = '\0';
            pcVar6[0x1d] = '\0';
            pcVar6[0x1e] = '\0';
            pcVar6[0x1f] = '\0';
            pcVar6[0x40] = '\0';
            pcVar6[0x41] = '\0';
            pcVar6[0x42] = '\0';
            pcVar6[0x43] = '\0';
            pcVar6[0x44] = '\0';
            pcVar6[0x45] = '\0';
            pcVar6[0x46] = '\0';
            pcVar6[0x47] = '\0';
            *pcVar6 = 'K';
            pcVar6[0x32] = -1;
            pcVar6[0x33] = -1;
            FUN_1400bf660((longlong)pcVar6);
            if (*(int *)(*param_1 + 0x94) < *(int *)(pcVar6 + 0x28)) {
              FUN_1400117e0((longlong *)param_1);
            }
            *(short *)(pcVar6 + 0x30) = (short)iVar12 + 1;
          }
          if (piVar8 == (int *)0x0) {
            piVar8 = (int *)FUN_1400b0080((longlong)*param_1,pcVar6);
          }
          else {
            iVar4 = *piVar8;
            lVar7 = (longlong)iVar4;
            if (iVar4 < piVar8[1]) {
              *piVar8 = iVar4 + 1;
              piVar14 = piVar8 + lVar7 * 8 + 4;
              piVar14[0] = 0;
              piVar14[1] = 0;
              piVar14[2] = 0;
              piVar14[3] = 0;
              (piVar8 + lVar7 * 8 + 8)[0] = 0;
              (piVar8 + lVar7 * 8 + 8)[1] = 0;
              *(char **)(piVar8 + lVar7 * 8 + 2) = pcVar6;
            }
            else {
              piVar8 = FUN_1400b0150((longlong)*param_1,piVar8,pcVar6);
            }
          }
          iVar12 = iVar12 + 1;
        } while (iVar12 < *(short *)(local_60 + 0x36));
      }
    }
    else {
      pcVar6 = (char *)FUN_14001cfd0((longlong)*param_1,0x48);
      if (pcVar6 != (char *)0x0) {
        pcVar6[0] = '\0';
        pcVar6[1] = '\0';
        pcVar6[2] = '\0';
        pcVar6[3] = '\0';
        pcVar6[4] = '\0';
        pcVar6[5] = '\0';
        pcVar6[6] = '\0';
        pcVar6[7] = '\0';
        pcVar6[8] = '\0';
        pcVar6[9] = '\0';
        pcVar6[10] = '\0';
        pcVar6[0xb] = '\0';
        pcVar6[0xc] = '\0';
        pcVar6[0xd] = '\0';
        pcVar6[0xe] = '\0';
        pcVar6[0xf] = '\0';
        pcVar6[0x30] = '\0';
        pcVar6[0x31] = '\0';
        pcVar6[0x32] = '\0';
        pcVar6[0x33] = '\0';
        pcVar6[0x34] = '\0';
        pcVar6[0x35] = '\0';
        pcVar6[0x36] = '\0';
        pcVar6[0x37] = '\0';
        pcVar6[0x38] = '\0';
        pcVar6[0x39] = '\0';
        pcVar6[0x3a] = '\0';
        pcVar6[0x3b] = '\0';
        pcVar6[0x3c] = '\0';
        pcVar6[0x3d] = '\0';
        pcVar6[0x3e] = '\0';
        pcVar6[0x3f] = '\0';
        pcVar6[0x20] = '\0';
        pcVar6[0x21] = '\0';
        pcVar6[0x22] = '\0';
        pcVar6[0x23] = '\0';
        pcVar6[0x24] = '\0';
        pcVar6[0x25] = '\0';
        pcVar6[0x26] = '\0';
        pcVar6[0x27] = '\0';
        pcVar6[0x28] = '\0';
        pcVar6[0x29] = '\0';
        pcVar6[0x2a] = '\0';
        pcVar6[0x2b] = '\0';
        pcVar6[0x2c] = '\0';
        pcVar6[0x2d] = '\0';
        pcVar6[0x2e] = '\0';
        pcVar6[0x2f] = '\0';
        pcVar6[0x10] = '\0';
        pcVar6[0x11] = '\0';
        pcVar6[0x12] = '\0';
        pcVar6[0x13] = '\0';
        pcVar6[0x14] = '\0';
        pcVar6[0x15] = '\0';
        pcVar6[0x16] = '\0';
        pcVar6[0x17] = '\0';
        pcVar6[0x18] = '\0';
        pcVar6[0x19] = '\0';
        pcVar6[0x1a] = '\0';
        pcVar6[0x1b] = '\0';
        pcVar6[0x1c] = '\0';
        pcVar6[0x1d] = '\0';
        pcVar6[0x1e] = '\0';
        pcVar6[0x1f] = '\0';
        pcVar6[0x40] = '\0';
        pcVar6[0x41] = '\0';
        pcVar6[0x42] = '\0';
        pcVar6[0x43] = '\0';
        pcVar6[0x44] = '\0';
        pcVar6[0x45] = '\0';
        pcVar6[0x46] = '\0';
        pcVar6[0x47] = '\0';
        *pcVar6 = 'K';
        pcVar6[0x32] = -1;
        pcVar6[0x33] = -1;
        FUN_1400bf660((longlong)pcVar6);
        if (*(int *)(*param_1 + 0x94) < *(int *)(pcVar6 + 0x28)) {
          FUN_1400117e0((longlong *)param_1);
        }
      }
      bVar11 = cVar2 == '\x01' ^ 0xf;
      piVar8 = (int *)FUN_1400b0080((longlong)*param_1,pcVar6);
    }
  }
  else {
    if (*(short *)(param_3 + 0x5e) == 0) {
      piVar8 = (int *)0x0;
    }
    else {
      piVar8 = (int *)0x0;
      uVar13 = 0;
      do {
        sVar3 = *(short *)(*(longlong *)(param_3 + 8) + uVar13 * 2);
        pcVar6 = (char *)FUN_14001cfd0((longlong)*param_1,0x48);
        if (pcVar6 != (char *)0x0) {
          pcVar6[0] = '\0';
          pcVar6[1] = '\0';
          pcVar6[2] = '\0';
          pcVar6[3] = '\0';
          pcVar6[4] = '\0';
          pcVar6[5] = '\0';
          pcVar6[6] = '\0';
          pcVar6[7] = '\0';
          pcVar6[8] = '\0';
          pcVar6[9] = '\0';
          pcVar6[10] = '\0';
          pcVar6[0xb] = '\0';
          pcVar6[0xc] = '\0';
          pcVar6[0xd] = '\0';
          pcVar6[0xe] = '\0';
          pcVar6[0xf] = '\0';
          pcVar6[0x30] = '\0';
          pcVar6[0x31] = '\0';
          pcVar6[0x32] = '\0';
          pcVar6[0x33] = '\0';
          pcVar6[0x34] = '\0';
          pcVar6[0x35] = '\0';
          pcVar6[0x36] = '\0';
          pcVar6[0x37] = '\0';
          pcVar6[0x38] = '\0';
          pcVar6[0x39] = '\0';
          pcVar6[0x3a] = '\0';
          pcVar6[0x3b] = '\0';
          pcVar6[0x3c] = '\0';
          pcVar6[0x3d] = '\0';
          pcVar6[0x3e] = '\0';
          pcVar6[0x3f] = '\0';
          pcVar6[0x20] = '\0';
          pcVar6[0x21] = '\0';
          pcVar6[0x22] = '\0';
          pcVar6[0x23] = '\0';
          pcVar6[0x24] = '\0';
          pcVar6[0x25] = '\0';
          pcVar6[0x26] = '\0';
          pcVar6[0x27] = '\0';
          pcVar6[0x28] = '\0';
          pcVar6[0x29] = '\0';
          pcVar6[0x2a] = '\0';
          pcVar6[0x2b] = '\0';
          pcVar6[0x2c] = '\0';
          pcVar6[0x2d] = '\0';
          pcVar6[0x2e] = '\0';
          pcVar6[0x2f] = '\0';
          pcVar6[0x10] = '\0';
          pcVar6[0x11] = '\0';
          pcVar6[0x12] = '\0';
          pcVar6[0x13] = '\0';
          pcVar6[0x14] = '\0';
          pcVar6[0x15] = '\0';
          pcVar6[0x16] = '\0';
          pcVar6[0x17] = '\0';
          pcVar6[0x18] = '\0';
          pcVar6[0x19] = '\0';
          pcVar6[0x1a] = '\0';
          pcVar6[0x1b] = '\0';
          pcVar6[0x1c] = '\0';
          pcVar6[0x1d] = '\0';
          pcVar6[0x1e] = '\0';
          pcVar6[0x1f] = '\0';
          pcVar6[0x40] = '\0';
          pcVar6[0x41] = '\0';
          pcVar6[0x42] = '\0';
          pcVar6[0x43] = '\0';
          pcVar6[0x44] = '\0';
          pcVar6[0x45] = '\0';
          pcVar6[0x46] = '\0';
          pcVar6[0x47] = '\0';
          *pcVar6 = 'K';
          pcVar6[0x32] = -1;
          pcVar6[0x33] = -1;
          FUN_1400bf660((longlong)pcVar6);
          if (*(int *)(*param_1 + 0x94) < *(int *)(pcVar6 + 0x28)) {
            FUN_1400117e0((longlong *)param_1);
          }
          *(short *)(pcVar6 + 0x30) = sVar3 + 1;
        }
        if (piVar8 == (int *)0x0) {
          piVar8 = (int *)FUN_1400b0080((longlong)*param_1,pcVar6);
        }
        else {
          iVar12 = *piVar8;
          lVar7 = (longlong)iVar12;
          if (iVar12 < piVar8[1]) {
            *piVar8 = iVar12 + 1;
            piVar14 = piVar8 + lVar7 * 8 + 4;
            piVar14[0] = 0;
            piVar14[1] = 0;
            piVar14[2] = 0;
            piVar14[3] = 0;
            (piVar8 + lVar7 * 8 + 8)[0] = 0;
            (piVar8 + lVar7 * 8 + 8)[1] = 0;
            *(char **)(piVar8 + lVar7 * 8 + 2) = pcVar6;
          }
          else {
            piVar8 = FUN_1400b0150((longlong)*param_1,piVar8,pcVar6);
          }
        }
        uVar13 = uVar13 + 1;
      } while (uVar13 < *(ushort *)(param_3 + 0x5e));
    }
    bVar11 = *(char *)(local_60 + 0x3f) == '\x01' ^ 0xf;
  }
  if ((param_4 != (int *)0x0) && (0 < *param_4)) {
    piVar14 = param_4 + 2;
    lVar7 = 0;
    do {
      if (*(char **)piVar14 == (char *)0x0) {
        pcVar6 = (char *)0x0;
        if (piVar8 == (int *)0x0) goto LAB_1400b9a90;
LAB_1400b9ad7:
        iVar12 = *piVar8;
        lVar10 = (longlong)iVar12;
        if (iVar12 < piVar8[1]) {
          *piVar8 = iVar12 + 1;
          piVar1 = piVar8 + lVar10 * 8 + 4;
          piVar1[0] = 0;
          piVar1[1] = 0;
          piVar1[2] = 0;
          piVar1[3] = 0;
          (piVar8 + lVar10 * 8 + 8)[0] = 0;
          (piVar8 + lVar10 * 8 + 8)[1] = 0;
          *(char **)(piVar8 + lVar10 * 8 + 2) = pcVar6;
        }
        else {
          piVar8 = FUN_1400b0150((longlong)*param_1,piVar8,pcVar6);
        }
      }
      else {
        pcVar6 = FUN_14007fd20((longlong)local_70,*(char **)piVar14,0,(undefined8 *)0x0);
        if (piVar8 != (int *)0x0) goto LAB_1400b9ad7;
LAB_1400b9a90:
        piVar8 = (int *)FUN_1400b0080((longlong)*param_1,pcVar6);
      }
      lVar7 = lVar7 + 1;
      piVar14 = piVar14 + 8;
    } while (lVar7 < *param_4);
  }
  pcVar6 = local_78;
  pbVar9 = (byte *)FUN_140061fe0((longlong *)param_1,(undefined8 *)piVar8,(undefined8 *)local_80,
                                 local_78,0,0,0,0x820000,0);
  puVar5 = local_70;
  if (pbVar9 != (byte *)0x0) {
    pbVar9[7] = pbVar9[7] | 8;
  }
  local_a4 = local_64;
  local_90 = 0;
  local_9c = 0;
  if (param_3 == 0) {
    local_a0 = 0xffffffff;
  }
  else {
    local_a0 = (uint)*(ushort *)(param_3 + 0x5e);
  }
  local_a8[0] = bVar11;
  FUN_14005fa20(param_1,pbVar9,local_a8,(ulonglong)pcVar6);
  if (pbVar9 == (byte *)0x0) {
    return;
  }
  FUN_140050200((longlong)puVar5,(undefined8 *)pbVar9,1);
  return;
}

