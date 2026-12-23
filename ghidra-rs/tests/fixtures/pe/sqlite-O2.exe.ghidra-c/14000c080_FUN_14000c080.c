
ulonglong FUN_14000c080(longlong *param_1,char *param_2,undefined8 param_3,longlong *param_4)

{
  longlong lVar1;
  longlong *plVar2;
  longlong *plVar3;
  uint uVar4;
  uint uVar5;
  ulonglong uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  bool bVar11;
  int iVar12;
  uint uVar13;
  longlong *plVar14;
  uint uVar15;
  undefined8 uVar16;
  longlong lVar17;
  longlong lVar18;
  uint uVar19;
  
  if ((char)param_1[2] != '\x02') {
    return 0;
  }
  lVar1 = *param_1;
  plVar2 = (longlong *)param_1[1];
  plVar2[1] = lVar1;
  if (*(char *)((longlong)plVar2 + 0x21) == '\0') goto LAB_14000c0d3;
  plVar3 = (longlong *)*plVar2;
  for (lVar18 = plVar2[2]; lVar18 != 0; lVar18 = *(longlong *)(lVar18 + 0x28)) {
    *(byte *)(lVar18 + 1) = *(byte *)(lVar18 + 1) & 0xfb;
  }
  if (*(char *)((longlong)plVar2 + 0x22) != '\0') goto LAB_14000c0d3;
  uVar10 = *(uint *)(plVar2 + 8);
  uVar4 = 0;
  if (1 < uVar10) {
    iVar12 = (uVar10 - 2) - (uVar10 - 2) % (*(uint *)(plVar2 + 7) / 5 + 1);
    uVar4 = iVar12 + (uint)(iVar12 + 1U == DAT_14011ca20 / *(uint *)((longlong)plVar2 + 0x34)) + 2;
  }
  if ((uVar4 == uVar10) || (uVar10 == DAT_14011ca20 / *(uint *)((longlong)plVar2 + 0x34) + 1)) {
    uVar16 = 0x10fa7;
LAB_14000c18e:
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,uVar16);
    return 0xb;
  }
  uVar4 = *(uint *)(*(longlong *)(plVar2[3] + 0x50) + 0x24);
  uVar19 = uVar4 >> 0x18 | (uVar4 & 0xff0000) >> 8 | (uVar4 & 0xff00) << 8 | uVar4 << 0x18;
  uVar4 = uVar19;
  if (*(code **)(lVar1 + 0x158) != (code *)0x0) {
    lVar18 = (longlong)*(int *)(lVar1 + 0x28);
    if (lVar18 < 1) {
      lVar17 = 0;
    }
    else {
      plVar14 = (longlong *)(*(longlong *)(lVar1 + 0x20) + 8);
      lVar17 = 0;
      do {
        if ((longlong *)*plVar14 == param_1) goto LAB_14000c1f5;
        lVar17 = lVar17 + 1;
        plVar14 = plVar14 + 4;
      } while (lVar18 != lVar17);
      lVar17 = lVar18;
    }
LAB_14000c1f5:
    param_4 = (longlong *)(ulonglong)uVar19;
    uVar4 = (**(code **)(lVar1 + 0x158))
                      (*(undefined8 *)(lVar1 + 0x148),
                       *(undefined8 *)(*(longlong *)(lVar1 + 0x20) + lVar17 * 0x20),uVar10,param_4,
                       *(uint *)((longlong)plVar2 + 0x34));
    if (uVar19 <= uVar4) {
      uVar4 = uVar19;
    }
    if (uVar4 == 0) goto LAB_14000c0d3;
  }
  uVar5 = *(uint *)(plVar2 + 7) / 5;
  if (uVar10 < 2) {
    iVar12 = 0;
    uVar7 = DAT_14011ca20 / *(uint *)((longlong)plVar2 + 0x34);
  }
  else {
    iVar12 = (uVar10 - 2) - (uVar10 - 2) % (uVar5 + 1);
    uVar7 = DAT_14011ca20 / *(uint *)((longlong)plVar2 + 0x34);
    iVar12 = iVar12 + (uint)(iVar12 + 1U == uVar7) + 2;
  }
  uVar13 = (uVar4 - uVar10) + uVar5 + iVar12;
  uVar8 = uVar10 - (uVar13 / uVar5 + uVar4);
  uVar15 = uVar7 + 1;
  param_4 = (longlong *)(ulonglong)uVar15;
  bVar11 = uVar8 < uVar15 && uVar15 < uVar10;
  plVar14 = (longlong *)(ulonglong)CONCAT31((int3)(uVar13 >> 8),bVar11);
  uVar8 = uVar8 - bVar11;
  do {
    uVar9 = uVar8;
    uVar13 = 0;
    if (1 < uVar9) {
      uVar8 = (uVar9 - 2) - (uVar9 - 2) % (uVar5 + 1);
      plVar14 = (longlong *)(ulonglong)uVar8;
      uVar13 = uVar8 + (uVar8 + 1 == uVar7) + 2;
    }
    uVar8 = uVar9 - 1;
  } while ((uVar9 == uVar13) || (uVar9 == uVar15));
  if (uVar10 < uVar9) {
    uVar16 = 0x10fc2;
    goto LAB_14000c18e;
  }
  if (uVar9 < uVar10) {
    if ((byte *)plVar2[2] != (byte *)0x0) {
      bVar11 = false;
      plVar14 = (longlong *)0x0;
      uVar5 = FUN_14002cfc0((byte *)plVar2[2],0,(byte *)0x0);
      if (uVar5 != 0) goto LAB_14000c382;
    }
    do {
      plVar14 = (longlong *)(ulonglong)uVar10;
      param_4 = (longlong *)(ulonglong)(uint)(uVar4 == uVar19);
      uVar6 = FUN_14002cc80(plVar2,uVar9,plVar14,(uint)(uVar4 == uVar19));
      uVar10 = uVar10 - 1;
      uVar5 = (uint)uVar6;
      bVar11 = uVar5 == 0;
      if (uVar10 <= uVar9) break;
    } while (uVar5 == 0);
  }
  else {
    bVar11 = true;
    uVar5 = 0;
  }
LAB_14000c382:
  if ((!(bool)(uVar5 != 0x65 & (bVar11 ^ 1U))) && (uVar19 != 0)) {
    uVar5 = FUN_14000bb90(*(longlong *)(plVar2[3] + 0x70),param_2,plVar14,param_4);
    if (uVar4 == uVar19) {
      *(undefined4 *)(*(longlong *)(plVar2[3] + 0x50) + 0x20) = 0;
      *(undefined4 *)(*(longlong *)(plVar2[3] + 0x50) + 0x24) = 0;
    }
    *(uint *)(*(longlong *)(plVar2[3] + 0x50) + 0x1c) =
         uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 | uVar9 << 0x18;
    *(undefined1 *)((longlong)plVar2 + 0x23) = 1;
    *(uint *)(plVar2 + 8) = uVar9;
  }
  if (uVar5 != 0) {
    FUN_140026690(plVar3);
    return (ulonglong)uVar5;
  }
LAB_14000c0d3:
  plVar3 = (longlong *)*plVar2;
  if (*(char *)((longlong)plVar2 + 0x23) != '\0') {
    *(int *)(plVar3 + 4) = (int)plVar2[8];
  }
  uVar6 = FUN_14000bbe0(plVar3,param_2,(longlong *)0x0,param_4);
  return uVar6;
}

