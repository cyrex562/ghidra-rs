
undefined8 FUN_14004b1f0(longlong param_1,int param_2)

{
  longlong lVar1;
  uint uVar2;
  longlong lVar3;
  ushort uVar4;
  ushort uVar5;
  ushort uVar6;
  ushort uVar7;
  ushort uVar8;
  ushort *puVar9;
  ushort uVar10;
  uint uVar11;
  longlong lVar12;
  int iVar13;
  uint uVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  undefined8 uVar17;
  ulonglong uVar18;
  uint uVar19;
  longlong local_60;
  
  lVar3 = *(longlong *)(param_1 + 0x50);
  uVar15 = (ulonglong)*(byte *)(param_1 + 9);
  uVar5 = *(ushort *)(param_1 + 0x12);
  uVar7 = *(ushort *)(param_1 + 0x18);
  uVar19 = (uint)uVar5 + (uint)uVar7 * 2;
  uVar2 = *(uint *)(*(longlong *)(param_1 + 0x48) + 0x38);
  uVar16 = (ulonglong)uVar2;
  if (param_2 < (int)(uint)*(byte *)(lVar3 + 7 + uVar15)) {
LAB_14004b244:
    if ((ulonglong)uVar7 == 0) {
      uVar14 = uVar2;
    }
    else {
      uVar4 = *(ushort *)(lVar3 + 5 + uVar15);
      uVar4 = uVar4 << 8 | uVar4 >> 8;
      lVar1 = (ulonglong)uVar5 + lVar3;
      local_60 = 0;
      uVar18 = 0;
      lVar12 = lVar3;
      do {
        uVar5 = *(ushort *)(lVar1 + uVar18 * 2);
        uVar5 = uVar5 << 8 | uVar5 >> 8;
        if (((uint)uVar5 < (uint)uVar4) ||
           (uVar11 = (uint)uVar5, uVar11 != uVar2 - 4 && (int)(uVar2 - 4) <= (int)(uint)uVar5)) {
          uVar17 = 0x10615;
          goto LAB_14004b4c7;
        }
        uVar6 = (**(code **)(param_1 + 0x78))();
        uVar14 = (int)uVar16 - (uint)uVar6;
        uVar16 = (ulonglong)uVar14;
        if (((int)uVar14 < (int)(uint)uVar4) || ((int)uVar2 < (int)((uint)uVar5 + (uint)uVar6))) {
          uVar17 = 0x1061b;
          goto LAB_14004b4c7;
        }
        *(ushort *)(lVar1 + uVar18 * 2) = (ushort)uVar14 << 8 | (ushort)uVar14 >> 8;
        if (local_60 == 0) {
          if (uVar14 != uVar11) {
            lVar12 = *(longlong *)(**(longlong **)(param_1 + 0x48) + 0x110);
            FUN_1400d2d90((undefined8 *)(lVar12 + (ulonglong)uVar4),
                          (undefined8 *)((ulonglong)uVar4 + lVar3),(longlong)(int)(uVar2 - uVar4));
            local_60 = lVar12;
            goto LAB_14004b2cf;
          }
          local_60 = 0;
        }
        else {
LAB_14004b2cf:
          FUN_1400d2d90((undefined8 *)(uVar16 + lVar3),(undefined8 *)((ulonglong)uVar11 + lVar12),
                        (ulonglong)uVar6);
        }
        uVar18 = uVar18 + 1;
      } while (uVar7 != uVar18);
    }
    *(undefined1 *)(lVar3 + 7 + uVar15) = 0;
  }
  else {
    uVar4 = *(ushort *)(lVar3 + 1 + uVar15);
    uVar4 = uVar4 << 8 | uVar4 >> 8;
    if ((int)(uVar2 - 4) < (int)(uint)uVar4) {
      uVar17 = 0x105e4;
      goto LAB_14004b4c7;
    }
    if (uVar4 == 0) goto LAB_14004b244;
    uVar6 = *(ushort *)(lVar3 + (ulonglong)uVar4);
    uVar6 = uVar6 << 8 | uVar6 >> 8;
    uVar18 = (ulonglong)uVar6;
    if (uVar2 - 4 < (uint)uVar6) {
      uVar17 = 0x105e7;
      goto LAB_14004b4c7;
    }
    if ((uVar6 != 0) &&
       ((*(char *)(lVar3 + uVar18) != '\0' || (*(char *)(lVar3 + 1 + uVar18) != '\0'))))
    goto LAB_14004b244;
    uVar7 = *(ushort *)(lVar3 + 5 + uVar15);
    uVar7 = uVar7 << 8 | uVar7 >> 8;
    iVar13 = (uint)uVar4 - (uint)uVar7;
    if ((uint)uVar4 < (uint)uVar7 || iVar13 == 0) {
      uVar17 = 0x105ef;
      goto LAB_14004b4c7;
    }
    uVar8 = *(ushort *)(lVar3 + 2 + (ulonglong)uVar4);
    uVar8 = uVar8 << 8 | uVar8 >> 8;
    uVar11 = (uint)uVar8;
    uVar14 = (uint)uVar8 + (uint)uVar4;
    if (uVar6 == 0) {
      uVar10 = 0;
      if ((int)uVar2 < (int)uVar14) {
        uVar17 = 0x105f8;
        goto LAB_14004b4c7;
      }
    }
    else {
      if (uVar6 < uVar14) {
        uVar17 = 0x105f2;
        goto LAB_14004b4c7;
      }
      uVar10 = *(ushort *)(lVar3 + 2 + uVar18);
      uVar10 = uVar10 << 8 | uVar10 >> 8;
      if ((int)uVar2 < (int)((uint)uVar6 + (uint)uVar10)) {
        uVar17 = 0x105f4;
        goto LAB_14004b4c7;
      }
      FUN_1400d2ad0((undefined8 *)((ulonglong)(uVar14 + uVar10) + lVar3),
                    (undefined8 *)((ulonglong)uVar14 + lVar3),(longlong)(int)(uVar6 - uVar14));
      uVar11 = (uint)uVar8 + (uint)uVar10;
    }
    uVar14 = uVar11 + uVar7;
    FUN_1400d2ad0((undefined8 *)(lVar3 + (ulonglong)uVar14),
                  (undefined8 *)((ulonglong)(uint)uVar7 + lVar3),(longlong)iVar13);
    if (uVar5 < uVar19) {
      puVar9 = (ushort *)((ulonglong)uVar5 + lVar3);
      do {
        uVar7 = *puVar9 << 8 | *puVar9 >> 8;
        uVar5 = (ushort)uVar11;
        if ((uVar7 < uVar4) || (uVar5 = uVar10, uVar7 < uVar6)) {
          *puVar9 = (uVar7 + uVar5) * 0x100 | (ushort)(uVar7 + uVar5) >> 8;
        }
        puVar9 = puVar9 + 1;
      } while (puVar9 < (ushort *)((ulonglong)uVar19 + lVar3));
    }
  }
  if ((uint)*(byte *)(lVar3 + 7 + uVar15) + (uVar14 - uVar19) == *(int *)(param_1 + 0x14)) {
    *(ushort *)(lVar3 + 5 + uVar15) = (ushort)uVar14 << 8 | (ushort)uVar14 >> 8;
    *(undefined2 *)(lVar3 + 1 + uVar15) = 0;
    FUN_1400d1de0((undefined1 (*) [16])((ulonglong)uVar19 + lVar3),0,
                  (longlong)(int)(uVar14 - uVar19));
    return 0;
  }
  uVar17 = 0x1062e;
LAB_14004b4c7:
  FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,uVar17);
  return 0xb;
}

