
undefined8 FUN_140029010(longlong param_1)

{
  char cVar1;
  ushort uVar2;
  ushort uVar3;
  int iVar4;
  longlong lVar5;
  ushort uVar6;
  ushort uVar7;
  undefined8 uVar8;
  ulonglong uVar9;
  
  uVar2 = *(ushort *)(param_1 + 0x18);
  iVar4 = *(int *)(*(longlong *)(param_1 + 0x48) + 0x38);
  cVar1 = *(char *)(param_1 + 8);
  if (uVar2 != 0) {
    uVar3 = *(ushort *)(param_1 + 0x12);
    lVar5 = *(longlong *)(param_1 + 0x50);
    uVar9 = 0;
    do {
      uVar6 = *(ushort *)((ulonglong)uVar3 + lVar5 + uVar9 * 2);
      uVar6 = uVar6 << 8 | uVar6 >> 8;
      uVar8 = 0x107f2;
      if (((uint)uVar6 < (uint)uVar3 + (uint)uVar2 * 2) ||
         ((int)((iVar4 - (uint)(cVar1 == '\0')) + -4) < (int)(uint)uVar6)) {
LAB_1400290a8:
        FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                      uVar8);
        return 0xb;
      }
      uVar7 = (**(code **)(param_1 + 0x78))(param_1,(ulonglong)uVar6 + lVar5);
      if (iVar4 < (int)((uint)uVar7 + (uint)uVar6)) {
        uVar8 = 0x107f7;
        goto LAB_1400290a8;
      }
      uVar9 = uVar9 + 1;
    } while (uVar9 < *(ushort *)(param_1 + 0x18));
  }
  return 0;
}

