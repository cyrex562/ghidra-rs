
uint FUN_14000b650(longlong param_1,ulonglong param_2,longlong param_3,int param_4)

{
  uint uVar1;
  uint uVar2;
  longlong lVar3;
  longlong lVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  longlong lVar11;
  undefined8 **ppuVar12;
  longlong *plVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  undefined8 *local_48;
  
  plVar13 = *(longlong **)(*(longlong *)(param_1 + 8) + 8);
  lVar3 = *plVar13;
  uVar1 = *(uint *)(*(longlong *)(*(longlong *)(param_1 + 0x28) + 8) + 0x34);
  uVar8 = (ulonglong)(int)uVar1;
  uVar2 = *(uint *)((longlong)plVar13 + 0x34);
  uVar14 = (ulonglong)(int)uVar2;
  uVar7 = 0;
  uVar5 = uVar2;
  if ((int)uVar1 < (int)uVar2) {
    uVar5 = uVar1;
  }
  if (uVar1 != uVar2) {
    if (*(char *)(lVar3 + 0x10) != '\0') {
      return 8;
    }
    uVar7 = (uint)(*(char *)(lVar3 + 0x14) != '\0') << 3;
  }
  if ((uVar7 == 0) && (0 < (int)uVar1)) {
    lVar11 = (param_2 & 0xffffffff) * uVar8;
    uVar15 = lVar11 - uVar8;
    do {
      local_48 = (undefined8 *)0x0;
      if ((uVar15 | uVar14) >> 0x20 == 0) {
        uVar9 = (uVar15 & 0xffffffff) % (ulonglong)uVar2;
        uVar6 = (uint)((uVar15 & 0xffffffff) / (ulonglong)uVar2);
      }
      else {
        uVar6 = (uint)((longlong)uVar15 / (longlong)uVar14);
        uVar9 = (longlong)uVar15 % (longlong)uVar14;
      }
      uVar7 = 0;
      if (DAT_14011ca20 / *(uint *)(*(longlong *)(*(longlong *)(param_1 + 8) + 8) + 0x34) != uVar6)
      {
        plVar13 = (longlong *)0x0;
        ppuVar12 = &local_48;
        uVar7 = (**(code **)(lVar3 + 0x108))(lVar3);
        if (uVar7 == 0) {
          lVar4 = local_48[5];
          if (((*(byte *)((longlong)local_48 + 0x34) & 4) == 0) ||
             (*(uint *)(lVar4 + 0x20) < *(uint *)(local_48 + 6))) {
            uVar7 = *(uint *)(lVar4 + 0x30);
            if (uVar7 == 0) {
              if (*(uint *)(lVar4 + 0xc0) < *(uint *)(lVar4 + 0xb8)) {
                uVar7 = FUN_14002c000((longlong)local_48);
              }
              else {
                uVar7 = FUN_14002c390((longlong)local_48,(ulonglong)*(uint *)(lVar4 + 0xb8),ppuVar12
                                      ,plVar13);
              }
              goto LAB_14000b7b8;
            }
          }
          else {
            if (*(int *)(lVar4 + 0x80) != 0) {
              uVar7 = FUN_1400225b0((longlong)local_48);
LAB_14000b7b8:
              if (uVar7 != 0) goto LAB_14000b830;
            }
            if ((uVar15 | uVar8) >> 0x20 == 0) {
              uVar10 = (uVar15 & 0xffffffff) % (ulonglong)uVar1;
            }
            else {
              uVar10 = (longlong)uVar15 % (longlong)uVar8;
            }
            lVar4 = local_48[1];
            FUN_1400d2d90((undefined8 *)(uVar9 + lVar4),(undefined8 *)(uVar10 + param_3),
                          (longlong)(int)uVar5);
            uVar7 = 0;
            *(undefined1 *)local_48[2] = 0;
            if ((param_4 == 0) && (uVar15 == 0)) {
              uVar6 = *(uint *)(*(longlong *)(*(longlong *)(param_1 + 0x28) + 8) + 0x40);
              *(uint *)((longlong)(uVar9 + lVar4) + 0x1c) =
                   uVar6 >> 0x18 | (uVar6 & 0xff0000) >> 8 | (uVar6 & 0xff00) << 8 | uVar6 << 0x18;
            }
          }
        }
LAB_14000b830:
        if (local_48 != (undefined8 *)0x0) {
          if ((*(byte *)((longlong)local_48 + 0x34) & 0x20) == 0) {
            FUN_1400208a0(local_48);
          }
          else {
            lVar4 = local_48[5];
            *(int *)(lVar4 + 0x98) = *(int *)(lVar4 + 0x98) + -1;
            local_48[4] = *(undefined8 *)(lVar4 + 0xa8);
            *(undefined8 **)(lVar4 + 0xa8) = local_48;
            (**(code **)(**(longlong **)(lVar4 + 0x48) + 0x90))
                      (*(longlong **)(lVar4 + 0x48),
                       (ulonglong)(*(int *)(local_48 + 6) - 1) * *(longlong *)(lVar4 + 0xc0),
                       local_48[1]);
          }
        }
      }
    } while ((uVar7 == 0) && (uVar15 = uVar15 + uVar14, (longlong)uVar15 < lVar11));
  }
  return uVar7;
}

