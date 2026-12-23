
void copy_upper(undefined8 *param_1,undefined1 (*param_2) [16])

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  int iVar4;
  uint uVar5;
  char cVar6;
  uint extraout_r1;
  uint uVar7;
  uint uVar8;
  char *pcVar9;
  char *pcVar10;
  undefined1 (*pauVar11) [16];
  undefined8 *puVar12;
  uint uVar13;
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  
                    /* 0x1123  6  copy_upper */
  iVar4 = FUN_10002194((int)param_2);
  uVar8 = iVar4 + 1;
  uVar13 = 0;
  uVar5 = uVar8;
  if (uVar8 < 2) {
    uVar5 = 1;
  }
  uVar7 = extraout_r1;
  if (0xf < uVar8) {
    uVar7 = (int)param_1 - (int)param_2;
  }
  if (0xf < uVar8 && 0xf < uVar7) {
    uVar13 = uVar5 & 0xfffffff0;
    auVar1._8_8_ = SUB168((undefined1  [16])0x0,8);
    auVar1._0_8_ = 0x9f9f9f9f9f9f9f9f;
    auVar2._8_8_ = SUB168((undefined1  [16])0x0,8);
    auVar2._0_8_ = 0x1a1a1a1a1a1a1a1a;
    auVar3._8_8_ = SUB168((undefined1  [16])0x0,8);
    auVar3._0_8_ = 0xe0e0e0e0e0e0e0e0;
    uVar7 = uVar13;
    pauVar11 = param_2;
    puVar12 = param_1;
    do {
      auVar14 = *pauVar11;
      pauVar11 = pauVar11 + 1;
      uVar7 = uVar7 - 0x10;
      auVar15 = VectorAdd(auVar14,*(undefined1 (*) [16])(auVar1 << 0x40 | auVar1),1);
      auVar15 = VectorCompareGreaterThan(*(undefined1 (*) [16])(auVar2 << 0x40 | auVar2),auVar15,1);
      auVar14 = VectorAdd(auVar14,auVar15 & *(undefined1 (*) [16])(auVar3 << 0x40 | auVar3),1);
      *puVar12 = auVar14._0_8_;
      puVar12[1] = auVar14._8_8_;
      puVar12 = puVar12 + 2;
    } while (uVar7 != 0);
    if (uVar8 == uVar13) {
      return;
    }
  }
  iVar4 = uVar5 - uVar13;
  pcVar9 = *param_2 + uVar13;
  pcVar10 = (char *)((int)param_1 + uVar13);
  do {
    cVar6 = *pcVar9;
    if ((byte)(cVar6 + 0x9fU) < 0x1a) {
      cVar6 = cVar6 + -0x20;
    }
    *pcVar10 = cVar6;
    iVar4 = iVar4 + -1;
    pcVar9 = pcVar9 + 1;
    pcVar10 = pcVar10 + 1;
  } while (iVar4 != 0);
  return;
}

