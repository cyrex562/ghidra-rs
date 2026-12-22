
undefined8 writeJournalHdr_constprop_0(long param_1)

{
  undefined8 *puVar1;
  int iVar2;
  uint uVar3;
  long lVar4;
  ulong uVar5;
  undefined8 uVar6;
  long lVar7;
  uint uVar8;
  uint uVar9;
  
  uVar3 = *(uint *)(param_1 + 0xb8);
  uVar5 = (ulong)uVar3;
  lVar7 = (long)*(int *)(param_1 + 0x80);
  puVar1 = *(undefined8 **)(param_1 + 0x110);
  uVar8 = *(uint *)(param_1 + 0xc0);
  if (uVar3 <= *(uint *)(param_1 + 0xc0)) {
    uVar8 = uVar3;
  }
  if (0 < *(int *)(param_1 + 0x80)) {
    lVar4 = *(long *)(param_1 + 0x78);
    lVar7 = lVar7 * 0x38 + lVar4;
    do {
      if (*(long *)(lVar4 + 8) == 0) {
        *(undefined8 *)(lVar4 + 8) = *(undefined8 *)(param_1 + 0x60);
      }
      lVar4 = lVar4 + 0x38;
    } while (lVar4 != lVar7);
  }
  lVar4 = 0;
  if (*(long *)(param_1 + 0x60) != 0) {
    lVar4 = *(long *)(param_1 + 0x60) + -1;
    lVar7 = lVar4 % (long)uVar5;
    lVar4 = (lVar4 / (long)uVar5 + 1) * uVar5;
  }
  *(long *)(param_1 + 0x60) = lVar4;
  *(long *)(param_1 + 0x68) = lVar4;
  if ((*(char *)(param_1 + 0xb) == '\0') && (*(char *)(param_1 + 9) != '\x04')) {
    lVar4 = **(long **)(param_1 + 0x48);
    if (lVar4 != 0) {
      uVar5 = (**(code **)(lVar4 + 0x60))(*(long **)(param_1 + 0x48),uVar5,lVar7);
      if ((uVar5 & 0x200) != 0) goto LAB_00451087;
    }
    *puVar1 = 0;
    *(undefined4 *)(puVar1 + 1) = 0;
  }
  else {
LAB_00451087:
    *(undefined4 *)(puVar1 + 1) = 0xffffffff;
    *puVar1 = 0xd763a120f905d5d9;
  }
  iVar2 = sqlite3_initialize();
  if (iVar2 == 0) {
    sqlite3_randomness_part_0(4);
  }
  uVar3 = *(uint *)(param_1 + 0x38);
  uVar9 = 0;
  *(uint *)((long)puVar1 + 0xc) =
       uVar3 >> 0x18 | (uVar3 & 0xff0000) >> 8 | (uVar3 & 0xff00) << 8 | uVar3 << 0x18;
  uVar3 = *(uint *)(param_1 + 0x24);
  *(uint *)(puVar1 + 2) =
       uVar3 >> 0x18 | (uVar3 & 0xff0000) >> 8 | (uVar3 & 0xff00) << 8 | uVar3 << 0x18;
  uVar3 = *(uint *)(param_1 + 0xb8);
  *(uint *)((long)puVar1 + 0x14) =
       uVar3 >> 0x18 | (uVar3 & 0xff0000) >> 8 | (uVar3 & 0xff00) << 8 | uVar3 << 0x18;
  uVar3 = (uint)*(undefined8 *)(param_1 + 0xc0);
  *(uint *)(puVar1 + 3) =
       uVar3 >> 0x18 | (uVar3 & 0xff0000) >> 8 | (uVar3 & 0xff00) << 8 | uVar3 << 0x18;
  memset((void *)((long)puVar1 + 0x1c),0,(ulong)uVar8 - 0x1c);
  do {
    if (*(uint *)(param_1 + 0xb8) <= uVar9) {
      return 0;
    }
    uVar9 = uVar9 + uVar8;
    uVar6 = (**(code **)(**(long **)(param_1 + 0x50) + 0x18))
                      (*(long **)(param_1 + 0x50),puVar1,uVar8,*(undefined8 *)(param_1 + 0x60));
    *(long *)(param_1 + 0x60) = *(long *)(param_1 + 0x60) + (ulong)uVar8;
  } while ((int)uVar6 == 0);
  return uVar6;
}

