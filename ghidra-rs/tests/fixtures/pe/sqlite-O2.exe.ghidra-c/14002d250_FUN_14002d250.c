
/* WARNING: Removing unreachable block (ram,0x00014002d37c) */

uint FUN_14002d250(longlong param_1,uint param_2,ulonglong param_3,longlong *param_4,int param_5)

{
  ushort uVar1;
  uint uVar2;
  longlong *plVar3;
  longlong lVar4;
  longlong lVar5;
  uint uVar6;
  int iVar7;
  undefined1 (*pauVar8) [16];
  int iVar9;
  uint uVar10;
  ulonglong uVar11;
  longlong lVar12;
  ulonglong uVar13;
  undefined8 uVar14;
  longlong *plVar15;
  longlong *plVar16;
  uint uVar17;
  ulonglong uVar18;
  undefined8 *puVar19;
  undefined8 *local_68;
  int local_5c;
  longlong *local_58;
  ulonglong local_50;
  uint local_48;
  uint local_44;
  
  lVar12 = *(longlong *)(param_1 + 0x88);
  if (*(ushort *)(lVar12 + 0x18) <= *(ushort *)(param_1 + 0x56)) {
    uVar14 = 0x11327;
    goto LAB_14002d2fe;
  }
  uVar11 = param_3 & 0xffffffff;
  iVar7 = (int)param_3;
  plVar3 = *(longlong **)(param_1 + 0x20);
  plVar15 = param_4;
  FUN_14002d200(param_1);
  lVar4 = *(longlong *)(param_1 + 0x38);
  uVar1 = *(ushort *)(param_1 + 0x44);
  if ((ulonglong)((int)plVar3[7] - (uint)uVar1) < (ulonglong)(lVar4 - *(longlong *)(lVar12 + 0x50)))
  {
    uVar14 = 0x11336;
    goto LAB_14002d2fe;
  }
  uVar6 = (uint)uVar1;
  uVar18 = (ulonglong)(param_2 - uVar6);
  local_58 = param_4;
  if (param_2 < uVar1) {
    iVar9 = uVar6 - param_2;
    if (iVar7 + param_2 <= uVar6) {
      iVar9 = iVar7;
    }
    plVar16 = (longlong *)((ulonglong)param_2 + lVar4);
    if (param_5 == 0) {
LAB_14002d3ad:
      FUN_1400d2d90(param_4,plVar16,(longlong)iVar9);
      uVar6 = 0;
    }
    else {
      lVar12 = *(longlong *)(lVar12 + 0x70);
      lVar5 = *(longlong *)(lVar12 + 0x28);
      if (((*(byte *)(lVar12 + 0x34) & 4) != 0) &&
         (*(uint *)(lVar12 + 0x30) <= *(uint *)(lVar5 + 0x20))) {
        if (*(int *)(lVar5 + 0x80) != 0) {
          uVar6 = FUN_1400225b0(lVar12);
          goto LAB_14002d39f;
        }
LAB_14002d3a6:
        param_4 = plVar16;
        plVar16 = local_58;
        goto LAB_14002d3ad;
      }
      uVar6 = *(uint *)(lVar5 + 0x30);
      if (uVar6 == 0) {
        if (*(uint *)(lVar5 + 0xc0) < *(uint *)(lVar5 + 0xb8)) {
          uVar6 = FUN_14002c000(lVar12);
        }
        else {
          uVar6 = FUN_14002c390(lVar12,(ulonglong)*(uint *)(lVar5 + 0xb8),param_3,plVar15);
        }
LAB_14002d39f:
        if (uVar6 == 0) goto LAB_14002d3a6;
      }
    }
    local_58 = (longlong *)((longlong)local_58 + (longlong)iVar9);
    uVar10 = iVar7 - iVar9;
    uVar11 = (ulonglong)uVar10;
    uVar18 = 0;
    if (uVar6 == 0) goto LAB_14002d3cb;
  }
  else {
    uVar6 = 0;
LAB_14002d3cb:
    uVar10 = (uint)uVar11;
    if (uVar10 != 0) {
      local_44 = (int)plVar3[7] - 4;
      plVar15 = (longlong *)(ulonglong)local_44;
      uVar6 = *(uint *)(lVar4 + (ulonglong)*(ushort *)(param_1 + 0x44));
      uVar6 = uVar6 >> 0x18 | (uVar6 & 0xff0000) >> 8 | (uVar6 & 0xff00) << 8 | uVar6 << 0x18;
      local_48 = uVar6;
      if ((*(byte *)(param_1 + 1) & 4) == 0) {
        pauVar8 = (undefined1 (*) [16])0x0;
        uVar17 = ((((int)plVar3[7] - (uint)*(ushort *)(param_1 + 0x44)) + *(int *)(param_1 + 0x40))
                 - 5) / local_44;
        if (*(longlong *)(param_1 + 0x10) == 0) {
LAB_14002d42a:
          pauVar8 = (undefined1 (*) [16])
                    FUN_140002de0((longlong)pauVar8,(longlong)(int)(uVar17 * 2) << 2);
          if (pauVar8 == (undefined1 (*) [16])0x0) {
            return 7;
          }
          *(undefined1 (**) [16])(param_1 + 0x10) = pauVar8;
        }
        else {
          iVar7 = (*DAT_14011ca60)(*(longlong *)(param_1 + 0x10));
          pauVar8 = *(undefined1 (**) [16])(param_1 + 0x10);
          if (iVar7 < (int)(uVar17 * 4)) goto LAB_14002d42a;
        }
        lVar12 = 0;
        FUN_1400d1de0(pauVar8,0,(longlong)(int)uVar17 << 2);
        *(byte *)(param_1 + 1) = *(byte *)(param_1 + 1) | 4;
        plVar15 = (longlong *)(ulonglong)local_44;
      }
      else {
        uVar13 = uVar18 / local_44;
        lVar12 = 0;
        if (*(int *)(*(longlong *)(param_1 + 0x10) + uVar13 * 4) != 0) {
          lVar12 = (longlong)(int)uVar13;
          uVar6 = *(uint *)(*(longlong *)(param_1 + 0x10) + lVar12 * 4);
          uVar18 = uVar18 % (ulonglong)local_44;
          local_48 = uVar6;
        }
      }
      if (uVar6 != 0) {
        local_5c = (uint)(param_5 == 0) * 2;
        lVar12 = lVar12 * 4;
        do {
          lVar12 = lVar12 + 4;
          if (*(uint *)(plVar3 + 8) < uVar6) {
            uVar14 = 0x11374;
            goto LAB_14002d2fe;
          }
          lVar4 = *(longlong *)(param_1 + 0x10);
          *(uint *)(lVar4 + -4 + lVar12) = uVar6;
          uVar17 = (uint)uVar18;
          uVar10 = (uint)plVar15;
          if (uVar17 < uVar10) {
            iVar7 = (int)uVar11;
            iVar9 = uVar10 - uVar17;
            if (uVar17 + iVar7 <= uVar10) {
              iVar9 = iVar7;
            }
            uVar6 = (**(code **)(*plVar3 + 0x108))(*plVar3,uVar6,&local_68,local_5c);
            uVar13 = (ulonglong)iVar9;
            if (uVar6 == 0) {
              puVar19 = (undefined8 *)((ulonglong)(uVar17 + 4) + (longlong)local_68[1]);
              uVar6 = *(uint *)local_68[1];
              local_48 = uVar6 >> 0x18 | (uVar6 & 0xff0000) >> 8 | (uVar6 & 0xff00) << 8 |
                         uVar6 << 0x18;
              local_50 = uVar13;
              if (param_5 == 0) {
                FUN_1400d2d90(local_58,puVar19,uVar13);
                uVar6 = 0;
                plVar15 = (longlong *)(ulonglong)local_44;
              }
              else {
                lVar4 = local_68[5];
                if (((*(byte *)((longlong)local_68 + 0x34) & 4) == 0) ||
                   (*(uint *)(lVar4 + 0x20) < *(uint *)(local_68 + 6))) {
                  uVar6 = *(uint *)(lVar4 + 0x30);
                  plVar15 = (longlong *)(ulonglong)local_44;
                  if (uVar6 == 0) {
                    if (*(uint *)(lVar4 + 0xc0) < *(uint *)(lVar4 + 0xb8)) {
                      uVar6 = FUN_14002c000((longlong)local_68);
                    }
                    else {
                      uVar6 = FUN_14002c390((longlong)local_68,(ulonglong)*(uint *)(lVar4 + 0xb8),
                                            uVar13,plVar15);
                    }
                    goto LAB_14002d5bc;
                  }
                }
                else {
                  if (*(int *)(lVar4 + 0x80) != 0) {
                    uVar6 = FUN_1400225b0((longlong)local_68);
LAB_14002d5bc:
                    plVar15 = (longlong *)(ulonglong)local_44;
                    if (uVar6 != 0) goto LAB_14002d5e6;
                  }
                  FUN_1400d2d90(puVar19,local_58,local_50);
                  plVar15 = (longlong *)(ulonglong)local_44;
                  uVar6 = 0;
                }
              }
LAB_14002d5e6:
              uVar18 = 0;
              uVar13 = local_50;
              if (local_68 != (undefined8 *)0x0) {
                if ((*(byte *)((longlong)local_68 + 0x34) & 0x20) == 0) {
                  FUN_1400208a0(local_68);
                }
                else {
                  lVar4 = local_68[5];
                  *(int *)(lVar4 + 0x98) = *(int *)(lVar4 + 0x98) + -1;
                  local_68[4] = *(undefined8 *)(lVar4 + 0xa8);
                  *(undefined8 **)(lVar4 + 0xa8) = local_68;
                  (**(code **)(**(longlong **)(lVar4 + 0x48) + 0x90))
                            (*(longlong **)(lVar4 + 0x48),
                             (ulonglong)(*(int *)(local_68 + 6) - 1) * *(longlong *)(lVar4 + 0xc0),
                             local_68[1]);
                }
                plVar15 = (longlong *)(ulonglong)local_44;
                uVar13 = local_50;
              }
            }
            else {
              plVar15 = (longlong *)(ulonglong)local_44;
            }
            uVar11 = (ulonglong)(uint)(iVar7 - iVar9);
            if (iVar7 - iVar9 == 0) {
              return uVar6;
            }
            local_58 = (longlong *)((longlong)local_58 + uVar13);
          }
          else {
            uVar2 = *(uint *)(lVar4 + lVar12);
            if (uVar2 == 0) {
              uVar6 = FUN_14002d6f0(plVar3,uVar6,(longlong *)0x0,&local_48);
              plVar15 = (longlong *)(ulonglong)local_44;
              uVar18 = (ulonglong)(uVar17 - uVar10);
            }
            else {
              uVar6 = 0;
              uVar18 = (ulonglong)(uVar17 - uVar10);
              local_48 = uVar2;
            }
          }
          uVar10 = (uint)uVar11;
          if (uVar6 != 0) goto LAB_14002d66c;
          uVar6 = local_48;
        } while (local_48 != 0);
      }
      uVar6 = 0;
    }
  }
LAB_14002d66c:
  if (uVar6 != 0) {
    return uVar6;
  }
  if (uVar10 == 0) {
    return 0;
  }
  uVar14 = 0x113c9;
LAB_14002d2fe:
  FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,uVar14);
  return 0xb;
}

