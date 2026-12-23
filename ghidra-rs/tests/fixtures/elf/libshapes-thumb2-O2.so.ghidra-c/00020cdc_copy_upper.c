
void copy_upper(undefined8 *param_1,undefined1 (*param_2) [16])

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  usize uVar4;
  uint uVar5;
  int iVar6;
  char cVar7;
  uint extraout_r1;
  uint uVar8;
  uint uVar9;
  char *pcVar10;
  char *pcVar11;
  undefined1 (*pauVar12) [16];
  undefined8 *puVar13;
  uint uVar14;
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  
  uVar4 = strlen((c_char *)param_2);
  uVar9 = uVar4 + 1;
  uVar14 = 0;
  uVar5 = uVar9;
  if (uVar9 < 2) {
    uVar5 = 1;
  }
  uVar8 = extraout_r1;
  if (0xf < uVar9) {
    uVar8 = (int)param_1 - (int)param_2;
  }
  if (0xf < uVar9 && 0xf < uVar8) {
    uVar14 = uVar5 & 0xfffffff0;
    auVar1._8_8_ = SUB168((undefined1  [16])0x0,8);
    auVar1._0_8_ = 0x9f9f9f9f9f9f9f9f;
    auVar2._8_8_ = SUB168((undefined1  [16])0x0,8);
    auVar2._0_8_ = 0x1a1a1a1a1a1a1a1a;
    auVar3._8_8_ = SUB168((undefined1  [16])0x0,8);
    auVar3._0_8_ = 0xe0e0e0e0e0e0e0e0;
    uVar8 = uVar14;
    pauVar12 = param_2;
    puVar13 = param_1;
    do {
      auVar15 = *pauVar12;
      pauVar12 = pauVar12 + 1;
      uVar8 = uVar8 - 0x10;
      auVar16 = VectorAdd(auVar15,*(undefined1 (*) [16])(auVar1 << 0x40 | auVar1),1);
      auVar16 = VectorCompareGreaterThan(*(undefined1 (*) [16])(auVar2 << 0x40 | auVar2),auVar16,1);
      auVar15 = VectorAdd(auVar15,auVar16 & *(undefined1 (*) [16])(auVar3 << 0x40 | auVar3),1);
      *puVar13 = auVar15._0_8_;
      puVar13[1] = auVar15._8_8_;
      puVar13 = puVar13 + 2;
    } while (uVar8 != 0);
    if (uVar9 == uVar14) {
      return;
    }
  }
  iVar6 = uVar5 - uVar14;
  pcVar10 = *param_2 + uVar14;
  pcVar11 = (char *)((int)param_1 + uVar14);
  do {
    cVar7 = *pcVar10;
    if ((byte)(cVar7 + 0x9fU) < 0x1a) {
      cVar7 = cVar7 + -0x20;
    }
    *pcVar11 = cVar7;
    iVar6 = iVar6 + -1;
    pcVar10 = pcVar10 + 1;
    pcVar11 = pcVar11 + 1;
  } while (iVar6 != 0);
  return;
}

