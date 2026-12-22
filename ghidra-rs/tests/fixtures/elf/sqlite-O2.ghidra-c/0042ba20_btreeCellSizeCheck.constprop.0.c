
undefined8 btreeCellSizeCheck_constprop_0(long param_1)

{
  ushort uVar1;
  ushort uVar2;
  int iVar3;
  long lVar4;
  ushort uVar5;
  ushort uVar6;
  undefined8 uVar7;
  int iVar8;
  long lVar9;
  
  uVar1 = *(ushort *)(param_1 + 0x18);
  iVar3 = *(int *)(*(long *)(param_1 + 0x48) + 0x38);
  iVar8 = iVar3 + -5;
  if (*(char *)(param_1 + 8) != '\0') {
    iVar8 = iVar3 + -4;
  }
  if (uVar1 != 0) {
    uVar2 = *(ushort *)(param_1 + 0x12);
    lVar4 = *(long *)(param_1 + 0x50);
    lVar9 = 0;
    do {
      uVar5 = *(ushort *)(lVar4 + (ulong)uVar2 + lVar9 * 2);
      uVar5 = uVar5 << 8 | uVar5 >> 8;
      if (((uint)uVar5 < (uint)uVar2 + (uint)uVar1 * 2) || (iVar8 < (int)(uint)uVar5)) {
        uVar7 = 0x107f2;
LAB_0042bac4:
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar7,
                    "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
        return 0xb;
      }
      uVar6 = (**(code **)(param_1 + 0x78))(param_1,(ulong)uVar5 + lVar4);
      if (iVar3 < (int)((uint)uVar6 + (uint)uVar5)) {
        uVar7 = 0x107f7;
        goto LAB_0042bac4;
      }
      lVar9 = lVar9 + 1;
    } while ((int)lVar9 < (int)(uint)*(ushort *)(param_1 + 0x18));
  }
  return 0;
}

