
undefined8 FUN_14004b7a0(longlong param_1,int param_2,int param_3,longlong param_4)

{
  ushort *puVar1;
  ushort uVar2;
  uint uVar3;
  longlong lVar4;
  longlong lVar5;
  ushort *puVar6;
  uint uVar7;
  ulonglong uVar8;
  ushort *puVar9;
  ushort *puVar10;
  ushort *puVar11;
  ulonglong uVar12;
  undefined8 uVar13;
  ushort *puVar14;
  longlong lVar15;
  longlong lVar16;
  ulonglong local_48;
  
  uVar8 = (ulonglong)*(byte *)(param_4 + 9);
  lVar4 = *(longlong *)(param_4 + 0x50);
  uVar3 = *(uint *)(*(longlong **)(param_4 + 0x48) + 7);
  puVar14 = *(ushort **)(param_4 + 0x60);
  lVar5 = *(longlong *)(**(longlong **)(param_4 + 0x48) + 0x110);
  uVar2 = *(ushort *)(lVar4 + 5 + uVar8);
  uVar7 = (uint)(ushort)(uVar2 << 8 | uVar2 >> 8);
  local_48 = 0;
  if (uVar3 < uVar7) {
    uVar7 = 0;
  }
  puVar1 = (ushort *)(lVar4 + (ulonglong)uVar7);
  FUN_1400d2d90((undefined8 *)(lVar5 + (ulonglong)uVar7),(undefined8 *)puVar1,
                (ulonglong)(uVar3 - uVar7));
  if ((((*(int *)(param_1 + 0x50) <= param_2) && (local_48 = 1, *(int *)(param_1 + 0x54) <= param_2)
       ) && (local_48 = 2, *(int *)(param_1 + 0x58) <= param_2)) &&
     ((local_48 = 3, *(int *)(param_1 + 0x5c) <= param_2 &&
      (local_48 = 4, *(int *)(param_1 + 0x60) <= param_2)))) {
    local_48 = (ulonglong)(*(int *)(param_1 + 100) <= param_2) + 5;
  }
  puVar9 = (ushort *)((int)uVar3 + lVar4);
  lVar15 = (longlong)param_2;
  puVar11 = puVar9;
  do {
    puVar6 = *(ushort **)(param_1 + 0x20 + local_48 * 8);
    do {
      puVar10 = *(ushort **)(*(longlong *)(param_1 + 0x10) + lVar15 * 8);
      uVar12 = (ulonglong)*(ushort *)(*(longlong *)(param_1 + 0x18) + lVar15 * 2);
      if ((puVar10 < puVar1) || (puVar9 <= puVar10)) {
        if ((puVar10 < puVar6) && (puVar6 < (ushort *)((longlong)puVar10 + uVar12))) {
          uVar13 = 0x11bff;
          goto LAB_14004ba29;
        }
      }
      else {
        if (puVar9 < (ushort *)((longlong)puVar10 + uVar12)) {
          uVar13 = 0x11bfa;
          goto LAB_14004ba29;
        }
        puVar10 = (ushort *)((longlong)puVar10 + (lVar5 - lVar4));
      }
      puVar11 = (ushort *)((longlong)puVar11 - uVar12);
      lVar16 = (longlong)puVar11 - lVar4;
      *puVar14 = (ushort)lVar16 << 8 | (ushort)lVar16 >> 8;
      puVar14 = puVar14 + 1;
      if (puVar11 < puVar14) {
        uVar13 = 0x11c05;
LAB_14004ba29:
        FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                      uVar13);
        return 0xb;
      }
      FUN_1400d2ad0((undefined8 *)puVar11,(undefined8 *)puVar10,uVar12);
      lVar15 = lVar15 + 1;
      if (param_3 + param_2 <= lVar15) {
        *(short *)(param_4 + 0x18) = (short)param_3;
        *(undefined1 *)(param_4 + 0xc) = 0;
        *(undefined2 *)(lVar4 + 1 + uVar8) = 0;
        *(undefined1 *)(lVar4 + 3 + uVar8) = *(undefined1 *)(param_4 + 0x19);
        *(undefined1 *)(lVar4 + 4 + uVar8) = *(undefined1 *)(param_4 + 0x18);
        *(char *)(lVar4 + 5 + uVar8) = (char)((ulonglong)lVar16 >> 8);
        *(char *)(lVar4 + 6 + uVar8) = (char)lVar16;
        *(undefined1 *)(lVar4 + 7 + uVar8) = 0;
        return 0;
      }
    } while (lVar15 < *(int *)(param_1 + 0x50 + local_48 * 4));
    local_48 = (ulonglong)((int)local_48 + 1);
  } while( true );
}

