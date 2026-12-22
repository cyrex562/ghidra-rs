
ulong sqlite3BtreeCommitPhaseOne_part_0(long *param_1,undefined8 param_2)

{
  long *plVar1;
  long lVar2;
  long lVar3;
  undefined8 *puVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  ulong uVar9;
  undefined8 uVar10;
  undefined8 *puVar11;
  long lVar12;
  uint uVar13;
  uint uVar14;
  uint local_40;
  
  plVar1 = (long *)param_1[1];
  lVar2 = *param_1;
  lVar12 = *plVar1;
  plVar1[1] = lVar2;
  if (*(char *)((long)plVar1 + 0x21) == '\0') {
LAB_0045f749:
    if (*(char *)((long)plVar1 + 0x23) == '\0') goto LAB_0045f753;
    uVar7 = *(uint *)(plVar1 + 8);
  }
  else {
    for (lVar3 = plVar1[2]; lVar3 != 0; lVar3 = *(long *)(lVar3 + 0x28)) {
      *(byte *)(lVar3 + 1) = *(byte *)(lVar3 + 1) & 0xfb;
    }
    if (*(char *)((long)plVar1 + 0x22) != '\0') goto LAB_0045f749;
    uVar14 = *(uint *)(plVar1 + 8);
    uVar13 = 0;
    if (1 < uVar14) {
      iVar5 = (uVar14 - 2) - (uVar14 - 2) % (*(uint *)(plVar1 + 7) / 5 + 1);
      uVar13 = iVar5 + 2;
      if (uVar13 == sqlite3PendingByte / *(uint *)((long)plVar1 + 0x34) + 1) {
        uVar13 = iVar5 + 3;
      }
    }
    if ((uVar14 == uVar13) || (uVar14 == sqlite3PendingByte / *(uint *)((long)plVar1 + 0x34) + 1)) {
      uVar10 = 0x10fa7;
      goto LAB_0045fa44;
    }
    uVar13 = *(uint *)(*(long *)(plVar1[3] + 0x50) + 0x24);
    uVar6 = uVar13 >> 0x18 | (uVar13 & 0xff0000) >> 8 | (uVar13 & 0xff00) << 8 | uVar13 << 0x18;
    if (*(code **)(lVar2 + 0x150) != (code *)0x0) {
      puVar4 = *(undefined8 **)(lVar2 + 0x20);
      puVar11 = puVar4;
      if (0 < *(int *)(lVar2 + 0x28)) {
        iVar5 = 0;
        do {
          if (param_1 == (long *)puVar11[1]) goto LAB_0045f955;
          iVar5 = iVar5 + 1;
          puVar11 = puVar11 + 4;
        } while (iVar5 != *(int *)(lVar2 + 0x28));
        puVar11 = puVar4 + (long)iVar5 * 4;
      }
LAB_0045f955:
      local_40 = (**(code **)(lVar2 + 0x150))(*(undefined8 *)(lVar2 + 0x140),*puVar11,uVar14,uVar6);
      if (uVar6 <= local_40) {
        local_40 = uVar6;
      }
      if (local_40 != 0) goto LAB_0045f97c;
LAB_0045f9b4:
      lVar12 = *plVar1;
      goto LAB_0045f749;
    }
    local_40 = uVar6;
LAB_0045f97c:
    uVar7 = finalDbSize(plVar1,uVar14,local_40);
    uVar10 = 0x10fc2;
    if (uVar14 < uVar7) {
LAB_0045fa44:
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar10,
                  "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
      return 0xb;
    }
    if (uVar7 < uVar14) {
      if ((plVar1[2] == 0) || (uVar8 = saveCursorsOnList(plVar1[2],0,0), uVar8 == 0)) {
        do {
          uVar8 = incrVacuumStep(plVar1,uVar7,uVar14,uVar6 == local_40);
          uVar14 = uVar14 - 1;
          if (uVar14 <= uVar7) break;
        } while (uVar8 == 0);
        if ((uVar8 != 0x65) && (uVar8 != 0)) goto LAB_0045f812;
        if (uVar13 == 0) {
          if (uVar8 != 0) goto LAB_0045f812;
          goto LAB_0045f9b4;
        }
      }
      else if ((uVar8 != 0x65) || (uVar13 == 0)) goto LAB_0045f812;
    }
    else if (uVar13 == 0) goto LAB_0045f9b4;
    uVar8 = sqlite3PagerWrite(*(undefined8 *)(plVar1[3] + 0x70));
    if (uVar6 == local_40) {
      *(undefined4 *)(*(long *)(plVar1[3] + 0x50) + 0x20) = 0;
      *(undefined4 *)(*(long *)(plVar1[3] + 0x50) + 0x24) = 0;
    }
    *(uint *)(*(long *)(plVar1[3] + 0x50) + 0x1c) =
         uVar7 >> 0x18 | (uVar7 & 0xff0000) >> 8 | (uVar7 & 0xff00) << 8 | uVar7 << 0x18;
    *(undefined1 *)((long)plVar1 + 0x23) = 1;
    *(uint *)(plVar1 + 8) = uVar7;
    if (uVar8 != 0) {
LAB_0045f812:
      sqlite3PagerRollback(lVar12);
      return (ulong)uVar8;
    }
    lVar12 = *plVar1;
  }
  *(uint *)(lVar12 + 0x20) = uVar7;
LAB_0045f753:
  if (*(uint *)(lVar12 + 0x30) != 0) {
    return (ulong)*(uint *)(lVar12 + 0x30);
  }
  if ((DAT_004d92f0 == (code *)0x0) || (iVar5 = (*DAT_004d92f0)(400), iVar5 == 0)) {
    uVar9 = sqlite3PagerCommitPhaseOne_part_0(lVar12,param_2,0);
    return uVar9;
  }
  return 10;
}

