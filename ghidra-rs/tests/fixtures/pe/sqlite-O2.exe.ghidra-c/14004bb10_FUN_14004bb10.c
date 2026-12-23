
undefined8
FUN_14004bb10(longlong param_1,int param_2,uint param_3,undefined8 param_4,longlong param_5)

{
  byte bVar1;
  undefined2 uVar2;
  ushort uVar3;
  ulonglong uVar4;
  undefined8 uVar5;
  longlong lVar6;
  ulonglong uVar7;
  uint uVar8;
  ulonglong uVar9;
  int iVar10;
  int iVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  int iVar14;
  longlong lVar15;
  longlong lVar16;
  ushort *puVar17;
  uint uVar18;
  ulonglong uVar19;
  ulonglong local_90;
  ulonglong local_88;
  ulonglong local_80;
  longlong local_78;
  ulonglong local_70;
  ulonglong local_68;
  longlong local_60;
  undefined8 local_58;
  int local_4c;
  longlong local_48;
  
  local_68 = (ulonglong)param_3;
  local_78 = *(longlong *)(param_1 + 0x50);
  uVar4 = (ulonglong)*(byte *)(param_1 + 9);
  local_88 = (longlong)((int)param_4 * 2) + *(longlong *)(param_1 + 0x60);
  uVar3 = *(ushort *)(param_1 + 0x18);
  uVar18 = (uint)uVar3;
  uVar7 = (ulonglong)uVar3;
  local_48 = param_5;
  uVar8 = (uint)*(byte *)(param_1 + 0xc);
  local_60 = param_1;
  local_58 = param_4;
  local_4c = param_2;
  if (param_2 < (int)param_3) {
    local_80 = CONCAT44(local_80._4_4_,(uint)*(byte *)(param_1 + 0xc));
    uVar12 = (ulonglong)*(uint *)(*(longlong *)(param_1 + 0x48) + 0x38) + local_78;
    bVar1 = *(byte *)(param_1 + 10);
    lVar6 = local_78 + uVar4;
    lVar15 = (longlong)param_2;
    iVar14 = 0;
    uVar7 = 0;
    local_70 = (ulonglong)uVar3;
    uVar18 = 0;
    do {
      uVar13 = *(ulonglong *)(*(longlong *)(param_5 + 0x10) + lVar15 * 8);
      uVar8 = uVar18;
      if ((lVar6 + (ulonglong)bVar1 + 8 <= uVar13) && (uVar13 < uVar12)) {
        uVar8 = (uint)*(ushort *)(*(longlong *)(param_5 + 0x18) + lVar15 * 2);
        if (uVar7 == uVar8 + uVar13) {
          uVar8 = uVar18 + uVar8;
        }
        else {
          if (uVar7 != 0) {
            FUN_14004ad10(local_60,(int)uVar7 - (int)local_78,uVar18);
            param_5 = local_48;
          }
          if (uVar12 < uVar8 + uVar13) {
            iVar14 = 0;
            param_3 = (uint)local_68;
            uVar18 = (uint)local_70;
            param_1 = local_60;
            goto LAB_14004bca8;
          }
        }
        iVar14 = iVar14 + 1;
        uVar7 = uVar13;
      }
      param_1 = local_60;
      lVar15 = lVar15 + 1;
      uVar18 = uVar8;
    } while ((int)param_3 != lVar15);
    if (uVar7 != 0) {
      FUN_14004ad10(local_60,(int)uVar7 - (int)local_78,uVar8);
    }
    uVar18 = (uint)local_70;
    param_3 = (uint)local_68;
    if ((int)uVar18 < iVar14) {
      FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                    0x11cc9);
      return 0xb;
    }
LAB_14004bca8:
    param_2 = local_4c;
    FUN_1400d2ad0(*(undefined8 **)(param_1 + 0x60),
                  (undefined8 *)
                  ((longlong)(iVar14 * 2) + (longlong)*(undefined8 **)(param_1 + 0x60)),
                  (ulonglong)(uVar18 * 2));
    uVar7 = (ulonglong)(uVar18 - iVar14);
    uVar8 = (uint)local_80;
  }
  iVar10 = uVar18 + param_2 + uVar8;
  iVar14 = (int)local_58 + param_3;
  lVar6 = local_48;
  if (iVar14 < iVar10) {
    local_70 = *(ulonglong *)(param_1 + 0x50);
    uVar19 = *(uint *)(*(longlong *)(param_1 + 0x48) + 0x38) + local_70;
    bVar1 = *(byte *)(param_1 + 10);
    lVar15 = *(byte *)(param_1 + 9) + local_70;
    lVar16 = (longlong)iVar14;
    iVar14 = 0;
    uVar13 = 0;
    uVar12 = 0;
    local_80 = uVar7;
    do {
      uVar7 = *(ulonglong *)(*(longlong *)(lVar6 + 0x10) + lVar16 * 8);
      if (((ulonglong)bVar1 + lVar15 + 8 <= uVar7) && (uVar7 < uVar19)) {
        uVar18 = (uint)*(ushort *)(*(longlong *)(lVar6 + 0x18) + lVar16 * 2);
        uVar9 = uVar18 + uVar7;
        if (uVar12 == uVar9) {
          uVar13 = (ulonglong)((uint)uVar13 + uVar18);
        }
        else {
          if (uVar12 != 0) {
            FUN_14004ad10(local_60,(int)uVar12 - (int)local_70,(uint)uVar13);
            lVar6 = local_48;
          }
          uVar13 = (ulonglong)uVar18;
          if (uVar19 < uVar9) {
            iVar14 = 0;
            param_3 = (uint)local_68;
            iVar10 = (int)local_80;
            param_1 = local_60;
            goto LAB_14004bdcc;
          }
        }
        iVar14 = iVar14 + 1;
        uVar12 = uVar7;
      }
      param_1 = local_60;
      lVar16 = lVar16 + 1;
    } while (iVar10 != lVar16);
    iVar10 = (int)local_80;
    if (uVar12 != 0) {
      FUN_14004ad10(local_60,(int)uVar12 - (int)local_70,(uint)uVar13);
      lVar6 = local_48;
    }
    param_3 = (uint)local_68;
LAB_14004bdcc:
    uVar7 = (ulonglong)(uint)(iVar10 - iVar14);
    param_2 = local_4c;
  }
  uVar3 = *(ushort *)(local_78 + 5 + uVar4);
  local_90 = (ulonglong)(ushort)((uVar3 << 8 | uVar3 >> 8) - 1) + local_78 + 1;
  if ((local_88 <= local_90) && (local_90 <= *(ulonglong *)(param_1 + 0x58))) {
    iVar14 = param_2 - param_3;
    if (iVar14 != 0 && (int)param_3 <= param_2) {
      if ((int)local_58 < iVar14) {
        iVar14 = (int)local_58;
      }
      puVar17 = *(ushort **)(param_1 + 0x60);
      FUN_1400d2ad0((undefined8 *)((longlong)(iVar14 * 2) + (longlong)puVar17),(undefined8 *)puVar17
                    ,(longlong)((int)uVar7 * 2));
      uVar5 = FUN_14004c050(param_1,local_88,(longlong *)&local_90,puVar17,param_3,iVar14,local_48);
      lVar6 = local_48;
      if ((int)uVar5 != 0) goto LAB_14004bf5d;
      uVar7 = (ulonglong)(uint)((int)uVar7 + iVar14);
    }
    iVar14 = (int)uVar7;
    bVar1 = *(byte *)(param_1 + 0xc);
    if (bVar1 != 0) {
      uVar12 = 0;
      do {
        lVar15 = (ulonglong)*(ushort *)(param_1 + 0x1c + uVar12 * 2) + (longlong)param_2;
        iVar10 = (int)lVar15;
        iVar14 = iVar10 - param_3;
        if (iVar14 < (int)local_58 && -1 < iVar14) {
          puVar17 = (ushort *)((ulonglong)(uint)(iVar14 * 2) + *(longlong *)(param_1 + 0x60));
          iVar11 = (int)uVar7;
          if (iVar11 - iVar14 != 0 && iVar14 <= iVar11) {
            FUN_1400d2ad0((undefined8 *)(puVar17 + 1),(undefined8 *)puVar17,
                          (ulonglong)(uint)((iVar11 - iVar14) * 2));
            lVar6 = local_48;
          }
          if (*(short *)(*(longlong *)(lVar6 + 0x18) + lVar15 * 2) == 0) {
            FUN_14004c010(lVar6,iVar10);
            lVar6 = local_48;
          }
          uVar5 = FUN_14004c050(param_1,local_88,(longlong *)&local_90,puVar17,iVar10,1,lVar6);
          lVar6 = local_48;
          if ((int)uVar5 != 0) goto LAB_14004bf5d;
          uVar7 = (ulonglong)(iVar11 + 1);
          bVar1 = *(byte *)(param_1 + 0xc);
        }
        iVar14 = (int)uVar7;
        uVar12 = uVar12 + 1;
      } while (uVar12 < bVar1);
    }
    uVar5 = FUN_14004c050(param_1,local_88,(longlong *)&local_90,
                          (ushort *)((longlong)(iVar14 * 2) + *(longlong *)(param_1 + 0x60)),
                          iVar14 + param_3,(int)local_58 - iVar14,lVar6);
    lVar6 = local_48;
    if ((int)uVar5 == 0) {
      *(short *)(param_1 + 0x18) = (short)local_58;
      *(undefined1 *)(param_1 + 0xc) = 0;
      *(char *)(local_78 + 3 + uVar4) = (char)((ulonglong)local_58 >> 8);
      *(undefined1 *)(local_78 + 4 + uVar4) = *(undefined1 *)(param_1 + 0x18);
      uVar3 = (short)local_90 - (short)local_78;
      *(ushort *)(local_78 + 5 + uVar4) = uVar3 * 0x100 | uVar3 >> 8;
      return 0;
    }
  }
LAB_14004bf5d:
  if (0 < (int)local_58) {
    lVar15 = *(longlong *)(lVar6 + 0x18);
    lVar16 = (longlong)(int)param_3 * 2;
    iVar14 = (int)local_58 + 1;
    do {
      if (*(short *)(lVar15 + lVar16) == 0) {
        uVar2 = (**(code **)(*(longlong *)(lVar6 + 8) + 0x78))
                          (*(longlong *)(lVar6 + 8),
                           *(undefined8 *)(*(longlong *)(lVar6 + 0x10) + lVar16 * 4));
        lVar15 = *(longlong *)(local_48 + 0x18);
        *(undefined2 *)(lVar15 + lVar16) = uVar2;
        lVar6 = local_48;
      }
      lVar16 = lVar16 + 2;
      iVar14 = iVar14 + -1;
    } while (1 < iVar14);
  }
  uVar5 = FUN_14004b7a0(lVar6,param_3,(int)local_58,param_1);
  return uVar5;
}

