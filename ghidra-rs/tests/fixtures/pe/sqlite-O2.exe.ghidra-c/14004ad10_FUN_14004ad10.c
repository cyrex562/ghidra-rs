
undefined8 FUN_14004ad10(longlong param_1,uint param_2,uint param_3)

{
  byte bVar1;
  longlong lVar2;
  ulonglong uVar3;
  uint uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  byte bVar8;
  ushort uVar9;
  uint uVar10;
  ushort uVar11;
  undefined8 uVar12;
  ulonglong uVar13;
  uint uVar14;
  uint uVar15;
  
  uVar6 = (ulonglong)param_2;
  uVar7 = (ulonglong)param_3;
  uVar4 = (param_3 & 0xffff) + (param_2 & 0xffff);
  lVar2 = *(longlong *)(param_1 + 0x50);
  uVar5 = (ulonglong)*(byte *)(param_1 + 9);
  uVar13 = uVar5 + 1;
  uVar3 = uVar13;
  if ((*(char *)(lVar2 + 2 + uVar5) == '\0') && (*(char *)(lVar2 + uVar13) == '\0')) {
    uVar11 = 0;
  }
  else {
    do {
      uVar13 = uVar3;
      uVar10 = (uint)uVar13;
      uVar9 = *(ushort *)(lVar2 + uVar13);
      uVar11 = uVar9 << 8 | uVar9 >> 8;
      uVar14 = (uint)uVar11;
      if ((ushort)param_2 <= uVar11) goto LAB_14004adb9;
      uVar3 = (ulonglong)uVar11;
    } while (uVar10 + 4 <= uVar14);
    if (uVar11 != 0) {
      uVar12 = 0x10708;
      goto LAB_14004b06c;
    }
LAB_14004adb9:
    uVar15 = *(uint *)(*(longlong *)(param_1 + 0x48) + 0x38);
    if (uVar15 - 4 < uVar14) {
      uVar12 = 0x1070d;
      goto LAB_14004b06c;
    }
    if (uVar4 + 3 < uVar14 || uVar11 == 0) {
      bVar8 = 0;
    }
    else {
      bVar8 = (char)(uVar9 >> 8) - (char)uVar4;
      if (uVar14 < uVar4) {
        uVar12 = 0x10719;
        goto LAB_14004b06c;
      }
      uVar9 = *(ushort *)(lVar2 + 2 + (ulonglong)uVar11);
      uVar4 = (ushort)(uVar9 << 8 | uVar9 >> 8) + uVar14;
      if (uVar15 < uVar4) {
        uVar12 = 0x1071c;
        goto LAB_14004b06c;
      }
      uVar7 = (ulonglong)(uVar4 - param_2);
      uVar9 = *(ushort *)(lVar2 + (ulonglong)uVar11);
      uVar11 = uVar9 << 8 | uVar9 >> 8;
    }
    if (*(byte *)(param_1 + 9) + 1 < uVar10) {
      uVar9 = *(ushort *)(lVar2 + 2 + uVar13);
      uVar9 = uVar9 << 8 | uVar9 >> 8;
      uVar14 = param_2 & 0xffff;
      if (uVar14 <= uVar9 + uVar10 + 3) {
        uVar15 = uVar9 + uVar10;
        if (uVar14 < uVar15) {
          uVar12 = 0x10729;
          goto LAB_14004b06c;
        }
        bVar8 = bVar8 + ((char)uVar14 - (char)uVar15);
        uVar7 = (ulonglong)(uVar4 - uVar10);
        uVar6 = uVar13;
      }
    }
    bVar1 = *(byte *)(lVar2 + 7 + uVar5);
    if (bVar1 < bVar8) {
      uVar12 = 0x1072f;
      goto LAB_14004b06c;
    }
    *(byte *)(lVar2 + 7 + uVar5) = bVar1 - bVar8;
    param_2 = (uint)uVar6;
  }
  uVar9 = *(ushort *)(lVar2 + 5 + uVar5);
  uVar10 = (uint)(ushort)(uVar9 << 8 | uVar9 >> 8);
  if (uVar10 < (param_2 & 0xffff)) {
    *(ushort *)(lVar2 + uVar13) = (ushort)uVar6 << 8 | (ushort)uVar6 >> 8;
LAB_14004afa1:
    uVar6 = uVar6 & 0xffff;
    if ((*(byte *)(*(longlong *)(param_1 + 0x48) + 0x28) & 0xc) != 0) {
      FUN_1400d1de0((undefined1 (*) [16])(lVar2 + uVar6),0,uVar7 & 0xffff);
    }
    *(char *)(lVar2 + uVar6) = (char)(uVar11 >> 8);
    *(char *)(lVar2 + 1 + uVar6) = (char)uVar11;
    *(char *)(lVar2 + 2 + uVar6) = (char)(uVar7 >> 8);
    *(char *)(lVar2 + 3 + uVar6) = (char)uVar7;
    *(int *)(param_1 + 0x14) = *(int *)(param_1 + 0x14) + (param_3 & 0xffff);
    return 0;
  }
  if ((param_2 & 0xffff) < uVar10) {
    uVar12 = 0x10737;
  }
  else {
    if ((int)(uVar5 + 1) == (int)uVar13) {
      *(ushort *)(lVar2 + uVar5 + 1) = uVar11 << 8 | uVar11 >> 8;
      *(char *)(lVar2 + 5 + uVar5) = (char)(uVar4 >> 8);
      *(char *)(lVar2 + 6 + uVar5) = (char)uVar4;
      goto LAB_14004afa1;
    }
    uVar12 = 0x10738;
  }
LAB_14004b06c:
  FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,uVar12);
  return 0xb;
}

