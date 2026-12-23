
undefined8 readSuperJournal(long *param_1,undefined1 *param_2,uint param_3)

{
  uint uVar1;
  undefined8 uVar2;
  ulong uVar3;
  long lVar4;
  undefined8 *puVar5;
  uint *puVar6;
  byte *pbVar7;
  ulong uVar8;
  ulong uVar9;
  byte bVar10;
  byte bVar11;
  byte bVar12;
  byte bVar13;
  byte bVar14;
  byte bVar15;
  uint uVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  int iVar20;
  uint uVar21;
  int iVar22;
  int iVar23;
  int iVar24;
  int iVar25;
  int iVar26;
  int iVar27;
  int iVar28;
  int iVar29;
  int iVar30;
  int iVar31;
  int iVar32;
  int iVar33;
  int iVar34;
  int iVar35;
  int iVar36;
  int iVar37;
  int iVar38;
  int iVar39;
  int iVar40;
  int iVar41;
  int iVar42;
  int iVar43;
  int iVar44;
  int iVar45;
  int iVar46;
  int iVar47;
  int iVar48;
  undefined8 uVar49;
  undefined8 uVar50;
  undefined8 uVar51;
  uint local_40;
  undefined4 uStack_3c;
  long local_38;
  
  *param_2 = 0;
  uVar2 = (**(code **)(*param_1 + 0x30))(param_1,&local_38);
  if ((int)uVar2 != 0 || local_38 < 0x10) {
    return uVar2;
  }
  uVar2 = (**(code **)(*param_1 + 0x10))(param_1,&local_40,4,local_38 + -0x10);
  if ((int)uVar2 != 0) {
    return uVar2;
  }
  uVar21 = (local_40 & 0xff00ff00) >> 8;
  uVar1 = uVar21 | (local_40 & 0xff00ff) << 8;
  uVar1 = uVar1 >> 0x10 | uVar1 << 0x10;
  uVar9 = (ulong)uVar1;
  if (param_3 <= uVar1) {
    return 0;
  }
  if (uVar1 == 0) {
    return 0;
  }
  if (local_38 + -0x10 < (long)uVar9) {
    return 0;
  }
  uVar2 = (**(code **)(*param_1 + 0x10))(param_1,&local_40,4,local_38 + -0xc);
  uVar16 = local_40;
  if ((int)uVar2 != 0) {
    return uVar2;
  }
  uVar2 = (**(code **)(*param_1 + 0x10))(param_1,&local_40,8,local_38 + -8);
  if ((int)uVar2 != 0) {
    return uVar2;
  }
  if (CONCAT44(uStack_3c,local_40) != -0x289c5edf06fa2a27) {
    return 0;
  }
  uVar2 = (**(code **)(*param_1 + 0x10))(param_1,param_2,uVar9,(local_38 - uVar9) + -0x10);
  if ((int)uVar2 != 0) {
    return uVar2;
  }
  uVar16 = (uVar16 & 0xff00ff00) >> 8 | (uVar16 & 0xff00ff) << 8;
  uVar16 = uVar16 >> 0x10 | uVar16 << 0x10;
  if (uVar1 < 4) {
    uVar3 = 0;
  }
  else {
    if (uVar1 < 0x20) {
      uVar8 = 0;
    }
    else {
      iVar18 = 0;
      iVar19 = 0;
      iVar20 = 0;
      iVar22 = 0;
      iVar23 = 0;
      iVar24 = 0;
      iVar25 = 0;
      iVar26 = 0;
      iVar27 = 0;
      iVar28 = 0;
      iVar29 = 0;
      iVar30 = 0;
      iVar31 = 0;
      iVar32 = 0;
      uVar3 = uVar9 & 0xffffffe0;
      iVar33 = 0;
      iVar34 = 0;
      iVar35 = 0;
      iVar36 = 0;
      iVar41 = 0;
      iVar42 = 0;
      iVar43 = 0;
      iVar44 = 0;
      uVar8 = uVar9 & 0xffffffe0;
      iVar37 = 0;
      iVar38 = 0;
      iVar39 = 0;
      iVar40 = 0;
      iVar45 = 0;
      iVar46 = 0;
      iVar47 = 0;
      iVar48 = 0;
      iVar17 = 0;
      puVar5 = (undefined8 *)(param_2 + 0x10);
      do {
        uVar49 = puVar5[-1];
        uVar2 = puVar5[-2];
        uVar51 = puVar5[1];
        uVar50 = *puVar5;
        uVar8 = uVar8 - 0x20;
        puVar5 = puVar5 + 4;
        bVar12 = (byte)((ulong)uVar49 >> 0x28);
        bVar11 = (byte)((ulong)uVar2 >> 8);
        bVar13 = (byte)((ulong)uVar2 >> 0x28);
        bVar14 = (byte)((ulong)uVar51 >> 0x28);
        bVar10 = (byte)((ulong)uVar50 >> 8);
        bVar15 = (byte)((ulong)uVar50 >> 0x28);
        iVar29 = iVar29 - (CONCAT12(bVar12,(ushort)(byte)((ulong)uVar49 >> 0x20)) & 0xffff);
        iVar30 = iVar30 - (uint)bVar12;
        iVar31 = iVar31 - (uint)(byte)((ulong)uVar49 >> 0x30);
        iVar32 = iVar32 - (uint)(byte)((ulong)uVar49 >> 0x38);
        iVar20 = iVar20 - ((uint)uVar49 & 0xff);
        iVar22 = iVar22 - (uint)(byte)((ulong)uVar49 >> 8);
        iVar23 = iVar23 - (uint)(byte)((ulong)uVar49 >> 0x10);
        iVar24 = iVar24 - (uint)(byte)((ulong)uVar49 >> 0x18);
        iVar25 = iVar25 - (CONCAT12(bVar13,(ushort)(byte)((ulong)uVar2 >> 0x20)) & 0xffff);
        iVar26 = iVar26 - (uint)bVar13;
        iVar27 = iVar27 - (uint)(byte)((ulong)uVar2 >> 0x30);
        iVar28 = iVar28 - (uint)(byte)((ulong)uVar2 >> 0x38);
        uVar16 = uVar16 - ((CONCAT12(bVar11,(short)uVar2) & 0xff00ff) & 0xffff);
        iVar17 = iVar17 - (uint)bVar11;
        iVar18 = iVar18 - (uint)(byte)((ulong)uVar2 >> 0x10);
        iVar19 = iVar19 - (uint)(byte)((ulong)uVar2 >> 0x18);
        iVar45 = iVar45 - (CONCAT12(bVar14,(ushort)(byte)((ulong)uVar51 >> 0x20)) & 0xffff);
        iVar46 = iVar46 - (uint)bVar14;
        iVar47 = iVar47 - (uint)(byte)((ulong)uVar51 >> 0x30);
        iVar48 = iVar48 - (uint)(byte)((ulong)uVar51 >> 0x38);
        iVar37 = iVar37 - ((uint)uVar51 & 0xff);
        iVar38 = iVar38 - (uint)(byte)((ulong)uVar51 >> 8);
        iVar39 = iVar39 - (uint)(byte)((ulong)uVar51 >> 0x10);
        iVar40 = iVar40 - (uint)(byte)((ulong)uVar51 >> 0x18);
        iVar41 = iVar41 - (CONCAT12(bVar15,(ushort)(byte)((ulong)uVar50 >> 0x20)) & 0xffff);
        iVar42 = iVar42 - (uint)bVar15;
        iVar43 = iVar43 - (uint)(byte)((ulong)uVar50 >> 0x30);
        iVar44 = iVar44 - (uint)(byte)((ulong)uVar50 >> 0x38);
        iVar33 = iVar33 - ((CONCAT12(bVar10,(short)uVar50) & 0xff00ff) & 0xffff);
        iVar34 = iVar34 - (uint)bVar10;
        iVar35 = iVar35 - (uint)(byte)((ulong)uVar50 >> 0x10);
        iVar36 = iVar36 - (uint)(byte)((ulong)uVar50 >> 0x18);
      } while (uVar8 != 0);
      uVar16 = iVar33 + uVar16 + iVar37 + iVar20 + iVar41 + iVar25 + iVar45 + iVar29 +
               iVar34 + iVar17 + iVar38 + iVar22 + iVar42 + iVar26 + iVar46 + iVar30 +
               iVar35 + iVar18 + iVar39 + iVar23 + iVar43 + iVar27 + iVar47 + iVar31 +
               iVar36 + iVar19 + iVar40 + iVar24 + iVar44 + iVar28 + iVar48 + iVar32;
      if (uVar3 == uVar9) goto LAB_010570fc;
      uVar8 = uVar3;
      if ((uVar21 & 0x1c0000) == 0) goto LAB_010570e4;
    }
    iVar18 = 0;
    iVar19 = 0;
    uVar3 = uVar9 & 0xfffffffc;
    iVar17 = 0;
    lVar4 = uVar8 - uVar3;
    puVar6 = (uint *)(param_2 + uVar8);
    do {
      uVar21 = *puVar6;
      lVar4 = lVar4 + 4;
      bVar11 = (byte)(uVar21 >> 8);
      uVar16 = uVar16 - (CONCAT12(bVar11,(ushort)(byte)uVar21) & 0xffff);
      iVar17 = iVar17 - (uint)bVar11;
      iVar18 = iVar18 - (uVar21 >> 0x10 & 0xff);
      iVar19 = iVar19 - (uVar21 >> 0x18);
      puVar6 = puVar6 + 1;
    } while (lVar4 != 0);
    uVar16 = uVar16 + iVar17 + iVar18 + iVar19;
    if (uVar3 == uVar9) goto LAB_010570fc;
  }
LAB_010570e4:
  lVar4 = uVar9 - uVar3;
  pbVar7 = param_2 + uVar3;
  do {
    lVar4 = lVar4 + -1;
    uVar16 = uVar16 - *pbVar7;
    pbVar7 = pbVar7 + 1;
  } while (lVar4 != 0);
LAB_010570fc:
  if (uVar16 != 0) {
    uVar1 = 0;
  }
  *(undefined2 *)(param_2 + uVar1) = 0;
  return 0;
}

