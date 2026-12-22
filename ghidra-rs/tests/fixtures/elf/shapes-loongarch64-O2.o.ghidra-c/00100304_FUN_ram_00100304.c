
undefined8 FUN_ram_00100304(void)

{
  ulong uVar1;
  bool bVar2;
  char cVar3;
  long lVar4;
  ulong uVar5;
  char *pcVar6;
  ulong uVar7;
  byte *pbVar8;
  long lVar9;
  undefined8 *puVar10;
  ulong uVar11;
  long unaff_s0;
  long unaff_s1;
  undefined8 extraout_fa0;
  undefined8 uVar12;
  undefined8 extraout_var;
  undefined1 auVar13 [16];
  undefined1 in_v1 [16];
  undefined1 auVar14 [16];
  undefined1 in_v2 [16];
  undefined1 auVar15 [16];
  undefined1 in_v3 [16];
  undefined1 auVar16 [16];
  undefined1 in_v4 [16];
  undefined1 auVar17 [16];
  
  lVar4 = FUN_ram_00100304();
  auVar13._8_8_ = extraout_var;
  auVar13._0_8_ = extraout_fa0;
  uVar5 = 0;
  uVar7 = lVar4 + 1;
  uVar1 = (1 < uVar7) * uVar7;
  uVar12 = extraout_fa0;
  if ((7 < uVar7) && (0x1f < (ulong)(unaff_s1 - unaff_s0))) {
    auVar13 = vldi(auVar13,0x39f);
    uVar12 = auVar13._0_8_;
    if (uVar7 < 0x20) {
      uVar11 = 0;
    }
    else {
      uVar5 = uVar1 & 0xffffffffffffffe0;
      lVar4 = unaff_s1 + 0x10;
      lVar9 = unaff_s0 + 0x10;
      uVar11 = uVar5;
      do {
        auVar14 = vld(in_v1,lVar9,0xfffffffffffffff0);
        auVar15 = vld(in_v2,lVar9,0);
        auVar16 = vadd.b(in_v3,auVar14,auVar13);
        auVar17 = vadd.b(in_v4,auVar15,auVar13);
        auVar16 = vslti.bu(auVar16,auVar16,0x1a);
        in_v4 = vslti.bu(auVar17,auVar17,0x1a);
        auVar16 = vandi.b(auVar16,auVar16,0xe0);
        auVar14 = vadd.b(auVar14,auVar14,auVar16);
        in_v3 = vandi.b(auVar16,in_v4,0xe0);
        auVar15 = vadd.b(auVar15,auVar15,in_v3);
        in_v1 = vst(auVar14,lVar4,0xfffffffffffffff0);
        in_v2 = vst(auVar15,lVar4,0);
        uVar11 = uVar11 - 0x20;
        lVar4 = lVar4 + 0x20;
        lVar9 = lVar9 + 0x20;
      } while (uVar11 != 0);
      if (uVar7 == uVar5) {
        return uVar12;
      }
      uVar11 = uVar5;
      if ((uVar1 & 0x18) == 0) goto LAB_ram_00100400;
    }
    uVar5 = uVar1 & 0xfffffffffffffff8;
    lVar4 = uVar11 - uVar5;
    lVar9 = unaff_s1 + uVar11;
    puVar10 = (undefined8 *)(unaff_s0 + uVar11);
    do {
      auVar14 = vinsgr2vr.d(in_v1,*puVar10,0);
      auVar15 = vadd.b(in_v2,auVar14,auVar13);
      auVar15 = vslti.bu(auVar15,auVar15,0x1a);
      in_v2 = vandi.b(auVar15,auVar15,0xe0);
      auVar14 = vadd.b(auVar14,auVar14,in_v2);
      in_v1 = vstelm.d(auVar14,lVar9,0,0);
      lVar4 = lVar4 + 8;
      lVar9 = lVar9 + 8;
      puVar10 = puVar10 + 1;
    } while (lVar4 != 0);
    if (uVar7 == uVar5) {
      return uVar12;
    }
  }
LAB_ram_00100400:
  lVar4 = (uVar1 | 1 >= uVar7) - uVar5;
  pbVar8 = (byte *)(unaff_s1 + uVar5);
  pcVar6 = (char *)(unaff_s0 + uVar5);
  do {
    cVar3 = *pcVar6;
    bVar2 = (byte)(cVar3 + 0x9fU) < 0x1a;
    *pbVar8 = bVar2 * (cVar3 + -0x20) | !bVar2 * cVar3;
    lVar4 = lVar4 + -1;
    pbVar8 = pbVar8 + 1;
    pcVar6 = pcVar6 + 1;
  } while (lVar4 != 0);
  return uVar12;
}

