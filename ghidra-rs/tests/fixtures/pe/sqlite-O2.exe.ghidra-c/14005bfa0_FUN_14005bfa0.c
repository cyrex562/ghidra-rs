
void FUN_14005bfa0(longlong *param_1,undefined *param_2,longlong param_3,int param_4)

{
  byte bVar1;
  short sVar2;
  longlong lVar3;
  longlong lVar4;
  bool bVar5;
  undefined8 *puVar6;
  ushort uVar7;
  int iVar8;
  code *pcVar9;
  char *pcVar10;
  longlong lVar11;
  uint uVar12;
  uint uVar13;
  ulonglong uVar14;
  undefined8 *puVar15;
  undefined8 local_98;
  code *pcStack_90;
  code *local_88;
  undefined8 uStack_80;
  undefined8 uStack_78;
  ulonglong local_70;
  undefined8 local_68;
  undefined8 uStack_60;
  undefined8 local_58;
  longlong local_50;
  longlong local_48;
  
  lVar11 = *param_1;
  lVar3 = param_1[0x27];
  if (lVar3 == 0) goto LAB_14005c1ca;
  if (*(char *)(lVar11 + 0xc5) == '\0') {
    uVar7 = 4;
  }
  else {
    uVar7 = *(char *)(lVar11 + 0xc4) != '\x01' | 4;
  }
  lVar4 = *(longlong *)(lVar3 + 8);
  sVar2 = *(short *)(lVar3 + 0x36);
  local_50 = lVar4 + (longlong)sVar2 * 0x18 + -0x18;
  uStack_78._0_6_ = CONCAT24(uVar7,(undefined4)uStack_78);
  pcStack_90 = FUN_14007bef0;
  local_88 = FUN_14007c060;
  local_70 = local_70 & 0xffffffff00000000;
  local_48 = lVar11;
  if (param_2 != (undefined *)0x0) {
    FUN_14007c080((longlong)&local_98,(longlong)param_2);
    if (uStack_78._4_2_ == 0) {
      FUN_1400117e0(param_1);
      lVar11 = local_48;
      goto LAB_14005c1ca;
    }
  }
  lVar11 = local_48;
  if ((*(byte *)(lVar4 + (longlong)sVar2 * 0x18 + -6) & 0x60) != 0) {
    FUN_1400117e0(param_1);
    lVar11 = local_48;
    goto LAB_14005c1ca;
  }
  pcStack_90 = (code *)0x0;
  local_68 = 0;
  uStack_60 = 0;
  uStack_78 = 0;
  local_70 = 0;
  local_88 = (code *)0x0;
  uStack_80 = 0;
  local_58 = 0;
  local_98 = (longlong *)0xb4;
  uVar12 = (param_4 - (int)param_3) + 1;
  puVar6 = (undefined8 *)(param_3 + -1);
  do {
    puVar15 = puVar6;
    uVar12 = uVar12 - 1;
    puVar6 = (undefined8 *)((longlong)puVar15 + 1);
  } while (((&DAT_1400fd560)[*(byte *)((longlong)puVar15 + 1)] & 1) != 0);
  if (0 < (int)uVar12) {
    do {
      if (((&DAT_1400fd560)[*(byte *)((longlong)puVar15 + (ulonglong)uVar12)] & 1) == 0)
      goto LAB_14005c0d7;
      uVar13 = uVar12 - 1;
      bVar5 = 0 < (int)uVar12;
      uVar12 = uVar13;
    } while (uVar13 != 0 && bVar5);
    uVar12 = 0;
  }
LAB_14005c0d7:
  uVar14 = (ulonglong)(int)uVar12;
  pcVar9 = (code *)FUN_14001cfd0(local_48,uVar14 + 1);
  if (pcVar9 != (code *)0x0) {
    FUN_1400d2d90((undefined8 *)pcVar9,(undefined8 *)((longlong)puVar15 + 1),uVar14);
    pcVar9[uVar14] = (code)0x0;
  }
  local_98 = (longlong *)CONCAT44(0x1000,(undefined4)local_98);
  pcStack_90 = pcVar9;
  local_88 = (code *)param_2;
  pcVar10 = FUN_14007fd20(lVar11,(char *)&local_98,1,(undefined8 *)0x0);
  if (pcVar9 != (code *)0x0) {
    if (lVar11 == 0) {
LAB_14005c18c:
      if (DAT_14011ca28 != 0) {
        iVar8 = (*DAT_14011ca60)(pcVar9);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(pcVar9);
    }
    else if (*(longlong *)(lVar11 + 0x300) == 0) {
      if (*(code **)(lVar11 + 0x1f0) <= pcVar9) goto LAB_14005c18c;
      if (pcVar9 < *(code **)(lVar11 + 0x1e0)) {
        if (pcVar9 < *(code **)(lVar11 + 0x1e8)) goto LAB_14005c18c;
        *(undefined8 *)pcVar9 = *(undefined8 *)(lVar11 + 0x1c8);
        *(code **)(lVar11 + 0x1c8) = pcVar9;
      }
      else {
        *(undefined8 *)pcVar9 = *(undefined8 *)(lVar11 + 0x1d8);
        *(code **)(lVar11 + 0x1d8) = pcVar9;
      }
    }
    else {
      FUN_14001cf80(lVar11,(ulonglong)pcVar9);
    }
  }
  FUN_140081cc0(param_1,lVar3,local_50,pcVar10);
LAB_14005c1ca:
  bVar1 = *(byte *)((longlong)param_1 + 0x10c);
  if (1 < bVar1) {
    uStack_80 = 0;
    uStack_78 = 0;
    local_70 = 0;
    pcStack_90 = FUN_14008a290;
    local_88 = FUN_14008a300;
    *(undefined1 *)((longlong)param_1 + 0x10c) = 3;
    local_98 = param_1;
    if (param_2 != (undefined *)0x0) {
      FUN_14007c080((longlong)&local_98,(longlong)param_2);
    }
    *(byte *)((longlong)param_1 + 0x10c) = bVar1;
  }
  if (param_2 != (undefined *)0x0) {
    FUN_14004fd70(lVar11,param_2);
  }
  return;
}

