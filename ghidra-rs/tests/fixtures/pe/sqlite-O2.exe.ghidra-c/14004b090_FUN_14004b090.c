
longlong FUN_14004b090(longlong param_1,int param_2,undefined4 *param_3)

{
  char *pcVar1;
  int iVar2;
  longlong lVar3;
  ushort uVar4;
  uint uVar5;
  uint uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  uint uVar9;
  undefined8 uVar10;
  ulonglong uVar11;
  uint uVar12;
  
  uVar8 = (ulonglong)*(byte *)(param_1 + 9);
  lVar3 = *(longlong *)(param_1 + 0x50);
  uVar11 = uVar8 + 1;
  uVar4 = *(ushort *)(lVar3 + 1 + uVar8);
  iVar2 = *(int *)(*(longlong *)(param_1 + 0x48) + 0x38);
  uVar9 = iVar2 - param_2;
  uVar6 = (uint)(ushort)(uVar4 << 8 | uVar4 >> 8);
  while( true ) {
    if ((int)uVar9 < (int)uVar6) {
      if ((int)uVar6 <= iVar2 + -4) {
        return 0;
      }
      uVar10 = 0x10679;
      goto LAB_14004b1bb;
    }
    uVar7 = (ulonglong)uVar6;
    uVar4 = *(ushort *)(lVar3 + 2 + uVar7);
    uVar4 = uVar4 << 8 | uVar4 >> 8;
    uVar5 = (uint)uVar4 - param_2;
    if (-1 < (int)uVar5) break;
    uVar5 = (uint)(ushort)(*(ushort *)(lVar3 + uVar7) << 8 | *(ushort *)(lVar3 + uVar7) >> 8);
    uVar12 = uVar4 + uVar6;
    uVar11 = (ulonglong)uVar6;
    uVar6 = uVar5;
    if (uVar5 <= uVar12) {
      if (uVar5 != 0) {
        uVar10 = 0x10672;
LAB_14004b1bb:
        FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                      uVar10);
        *param_3 = 0xb;
      }
      return 0;
    }
  }
  if (uVar5 < 4) {
    if (0x39 < *(byte *)(lVar3 + 7 + uVar8)) {
      return 0;
    }
    *(undefined2 *)(lVar3 + uVar11) = *(undefined2 *)(lVar3 + uVar7);
    pcVar1 = (char *)(lVar3 + 7 + uVar8);
    *pcVar1 = *pcVar1 + (char)uVar5;
  }
  else {
    if (uVar9 < uVar6 + uVar5) {
      uVar10 = 0x10664;
      goto LAB_14004b1bb;
    }
    *(ushort *)(lVar3 + 2 + uVar7) = (ushort)uVar5 << 8 | (ushort)uVar5 >> 8;
  }
  return lVar3 + (ulonglong)(uVar6 + uVar5);
}

