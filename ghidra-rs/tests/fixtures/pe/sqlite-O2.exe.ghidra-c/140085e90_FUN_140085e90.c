
void FUN_140085e90(longlong *param_1,longlong param_2,int param_3,char *param_4,uint param_5)

{
  char cVar1;
  longlong lVar2;
  undefined8 *puVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  uint uVar11;
  int iVar12;
  char *pcVar13;
  ulonglong uVar14;
  char *pcVar15;
  longlong lVar16;
  undefined8 *puVar17;
  undefined8 local_68;
  code *pcStack_60;
  undefined8 local_58;
  undefined8 uStack_50;
  undefined8 local_48;
  ulonglong uStack_40;
  
  pcVar13 = *(char **)(param_2 + 8 + (longlong)param_3 * 0x20);
  lVar2 = *param_1;
  if (pcVar13 == (char *)0x0) {
    if (*(char *)(lVar2 + 99) != '\0') {
      return;
    }
    pcVar13 = (char *)0x0;
    cVar1 = *param_4;
  }
  else {
    pcVar13 = FUN_14007fd20(lVar2,pcVar13,0,(undefined8 *)0x0);
    if (*(char *)(lVar2 + 99) != '\0') {
      if (pcVar13 == (char *)0x0) {
        return;
      }
      FUN_14004fd70(lVar2,pcVar13);
      return;
    }
    if (0 < (int)param_5) {
      local_68 = 0;
      local_48 = 0;
      local_58 = 0;
      uStack_50 = 0;
      pcStack_60 = FUN_1400861d0;
      uStack_40 = (ulonglong)param_5;
      if (pcVar13 == (char *)0x0) {
        pcVar13 = (char *)0x0;
        cVar1 = *param_4;
        goto joined_r0x000140085f0c;
      }
      FUN_14007c080((longlong)&local_68,(longlong)pcVar13);
    }
    cVar1 = *param_4;
  }
joined_r0x000140085f0c:
  if ((cVar1 == 'p') && (puVar3 = *(undefined8 **)(param_4 + 8), puVar3 != (undefined8 *)0x0)) {
    uVar14 = FUN_1400d1d60((longlong)puVar3);
    uVar14 = uVar14 & 0x3fffffff;
    if ((uVar14 != 0) &&
       (pcVar15 = (char *)FUN_14001cfd0(*param_1,uVar14 + 0x49), pcVar15 != (char *)0x0)) {
      pcVar15[0] = '\0';
      pcVar15[1] = '\0';
      pcVar15[2] = '\0';
      pcVar15[3] = '\0';
      pcVar15[4] = '\0';
      pcVar15[5] = '\0';
      pcVar15[6] = '\0';
      pcVar15[7] = '\0';
      pcVar15[8] = '\0';
      pcVar15[9] = '\0';
      pcVar15[10] = '\0';
      pcVar15[0xb] = '\0';
      pcVar15[0xc] = '\0';
      pcVar15[0xd] = '\0';
      pcVar15[0xe] = '\0';
      pcVar15[0xf] = '\0';
      pcVar15[0x30] = '\0';
      pcVar15[0x31] = '\0';
      pcVar15[0x32] = '\0';
      pcVar15[0x33] = '\0';
      pcVar15[0x34] = '\0';
      pcVar15[0x35] = '\0';
      pcVar15[0x36] = '\0';
      pcVar15[0x37] = '\0';
      pcVar15[0x38] = '\0';
      pcVar15[0x39] = '\0';
      pcVar15[0x3a] = '\0';
      pcVar15[0x3b] = '\0';
      pcVar15[0x3c] = '\0';
      pcVar15[0x3d] = '\0';
      pcVar15[0x3e] = '\0';
      pcVar15[0x3f] = '\0';
      pcVar15[0x20] = '\0';
      pcVar15[0x21] = '\0';
      pcVar15[0x22] = '\0';
      pcVar15[0x23] = '\0';
      pcVar15[0x24] = '\0';
      pcVar15[0x25] = '\0';
      pcVar15[0x26] = '\0';
      pcVar15[0x27] = '\0';
      pcVar15[0x28] = '\0';
      pcVar15[0x29] = '\0';
      pcVar15[0x2a] = '\0';
      pcVar15[0x2b] = '\0';
      pcVar15[0x2c] = '\0';
      pcVar15[0x2d] = '\0';
      pcVar15[0x2e] = '\0';
      pcVar15[0x2f] = '\0';
      pcVar15[0x10] = '\0';
      pcVar15[0x11] = '\0';
      pcVar15[0x12] = '\0';
      pcVar15[0x13] = '\0';
      pcVar15[0x14] = '\0';
      pcVar15[0x15] = '\0';
      pcVar15[0x16] = '\0';
      pcVar15[0x17] = '\0';
      pcVar15[0x18] = '\0';
      pcVar15[0x19] = '\0';
      pcVar15[0x1a] = '\0';
      pcVar15[0x1b] = '\0';
      pcVar15[0x1c] = '\0';
      pcVar15[0x1d] = '\0';
      pcVar15[0x1e] = '\0';
      pcVar15[0x1f] = '\0';
      pcVar15[0x40] = '\0';
      pcVar15[0x41] = '\0';
      pcVar15[0x42] = '\0';
      pcVar15[0x43] = '\0';
      pcVar15[0x44] = '\0';
      pcVar15[0x45] = '\0';
      pcVar15[0x46] = '\0';
      pcVar15[0x47] = '\0';
      *pcVar15 = 'p';
      pcVar15[0x32] = -1;
      pcVar15[0x33] = -1;
      *(char **)(pcVar15 + 8) = pcVar15 + 0x48;
      FUN_1400d2d90((undefined8 *)(pcVar15 + 0x48),puVar3,uVar14);
      pcVar15[uVar14 + 0x48] = '\0';
      pcVar15[0x28] = '\x01';
      pcVar15[0x29] = '\0';
      pcVar15[0x2a] = '\0';
      pcVar15[0x2b] = '\0';
      *(char **)(pcVar15 + 0x10) = pcVar13;
      pcVar15[4] = '\0';
      pcVar15[5] = '\x11';
      pcVar15[6] = '\0';
      pcVar15[7] = '\0';
      pcVar13 = pcVar15;
    }
  }
  param_4[7] = param_4[7] | 8;
  FUN_14004fd70(lVar2,param_4);
  uVar4 = *(undefined8 *)(pcVar13 + 8);
  uVar5 = *(undefined8 *)(pcVar13 + 0x10);
  uVar6 = *(undefined8 *)(pcVar13 + 0x18);
  uVar7 = *(undefined8 *)(pcVar13 + 0x20);
  uVar8 = *(undefined8 *)(pcVar13 + 0x28);
  uVar9 = *(undefined8 *)(pcVar13 + 0x30);
  uVar10 = *(undefined8 *)(pcVar13 + 0x38);
  *(undefined8 *)param_4 = *(undefined8 *)pcVar13;
  *(undefined8 *)(param_4 + 8) = uVar4;
  *(undefined8 *)(param_4 + 0x40) = *(undefined8 *)(pcVar13 + 0x40);
  *(undefined8 *)(param_4 + 0x30) = uVar9;
  *(undefined8 *)(param_4 + 0x38) = uVar10;
  *(undefined8 *)(param_4 + 0x20) = uVar7;
  *(undefined8 *)(param_4 + 0x28) = uVar8;
  *(undefined8 *)(param_4 + 0x10) = uVar5;
  *(undefined8 *)(param_4 + 0x18) = uVar6;
  uVar11 = *(uint *)(param_4 + 4);
  if (((uVar11 & 0x400) == 0) &&
     (puVar3 = *(undefined8 **)(param_4 + 8), puVar3 != (undefined8 *)0x0)) {
    lVar16 = FUN_1400d1d60((longlong)puVar3);
    puVar17 = FUN_14001cfd0(lVar2,lVar16 + 1U);
    if (puVar17 != (undefined8 *)0x0) {
      FUN_1400d2d90(puVar17,puVar3,lVar16 + 1U);
    }
    *(undefined8 **)(param_4 + 8) = puVar17;
    uVar11 = *(uint *)(param_4 + 4) | 0x10000;
    *(uint *)(param_4 + 4) = uVar11;
  }
  if (((uVar11 & 0x1000000) != 0) && (*(longlong *)(param_4 + 0x40) != 0)) {
    *(char **)(*(longlong *)(param_4 + 0x40) + 0x70) = param_4;
  }
  if (*(longlong *)(lVar2 + 0x300) != 0) {
    FUN_14001cf80(lVar2,(ulonglong)pcVar13);
    return;
  }
  if (pcVar13 < *(char **)(lVar2 + 0x1f0)) {
    if (*(char **)(lVar2 + 0x1e0) <= pcVar13) {
      *(undefined8 *)pcVar13 = *(undefined8 *)(lVar2 + 0x1d8);
      *(char **)(lVar2 + 0x1d8) = pcVar13;
      return;
    }
    if (*(char **)(lVar2 + 0x1e8) <= pcVar13) {
      *(undefined8 *)pcVar13 = *(undefined8 *)(lVar2 + 0x1c8);
      *(char **)(lVar2 + 0x1c8) = pcVar13;
      return;
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar12 = (*DAT_14011ca60)(pcVar13);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar12;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(pcVar13);
  return;
}

