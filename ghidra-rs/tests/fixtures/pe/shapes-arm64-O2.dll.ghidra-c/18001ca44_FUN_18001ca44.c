
undefined1  [16] FUN_18001ca44(ulonglong *param_1,ulonglong param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  bool bVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  uint uVar8;
  int iVar9;
  longlong lVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  longlong lVar13;
  int *piVar14;
  ulonglong *puVar15;
  ulonglong uVar16;
  undefined1 auVar17 [16];
  ulonglong local_30;
  ulonglong uStack_28;
  ulonglong local_20;
  ushort local_18;
  
  uVar8 = 1;
  if ((param_2 != 0) &&
     (uVar4 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar8 = uVar4 & 0x1ffff, (uVar4 & 0x1fff0) != 0)) {
    uVar8 = 0x10;
  }
  uVar4 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar4 = uVar4 + 1;
  }
  uVar8 = (uVar4 + uVar8) - 1 & -uVar8;
  uVar4 = uVar8 >> 2;
  uVar6 = (ulonglong)uVar4 & 0x3fff;
  if (uVar6 - 1 == 0 || (uVar4 & 0x3fff) == 0) {
    if ((uVar4 & 0x3fff) != 0) {
      if (uVar6 != 1) {
LAB_18001cbec:
        uVar7 = (ulonglong)uVar8 & 0xffff;
        if ((int)uVar7 == 0) {
          uVar6 = 0;
          if (0x41 < uVar7 * 8) {
            uVar6 = uVar7 * 8 - 0x42;
          }
        }
        else {
          piVar14 = (int *)(uVar7 + (longlong)param_1);
          lVar13 = 0;
          lVar10 = uVar6 - 1;
          do {
            piVar14 = piVar14 + -1;
            lVar13 = lVar13 + LZCOUNT(*piVar14);
            if (*piVar14 != 0) break;
            bVar5 = lVar10 != 0;
            lVar10 = lVar10 + -1;
          } while (bVar5);
          uVar16 = uVar7 * 8 - lVar13;
          uVar6 = 0;
          if (0x41 < uVar16) {
            uVar6 = uVar16 - 0x42;
          }
        }
        uVar16 = uVar6 >> 5;
        uVar8 = (uint)uVar6;
        if (uVar16 != 0) {
          lVar13 = uVar16 << 2;
          puVar15 = param_1;
          do {
            if ((int)*puVar15 != 0) {
              uVar16 = 1;
              goto LAB_18001cd0c;
            }
            lVar13 = lVar13 + -4;
            puVar15 = (ulonglong *)((longlong)puVar15 + 4);
          } while (lVar13 != 0);
        }
        uVar16 = (ulonglong)
                 ((*(uint *)((longlong)param_1 + uVar16 * 4) &
                  (-1 << (ulonglong)(uVar8 & 0x1f) ^ 0xffffffffU)) != 0);
LAB_18001cd0c:
        uVar12 = uVar6 & 7;
        if ((int)uVar7 == 0) {
          param_1 = (ulonglong *)0x1;
        }
        puVar15 = (ulonglong *)((longlong)param_1 + (uVar6 >> 3));
        uVar7 = (ulonglong)(byte)((byte)puVar15[1] >> uVar12);
        uVar6 = ((ulonglong)(byte)puVar15[1] << 1) << ((ulonglong)~(uint)uVar12 & 0x3f) |
                *puVar15 >> uVar12;
        if ((~uVar8 & 7) == 0) {
          uVar7 = uVar7 | (ulonglong)*(byte *)((longlong)puVar15 + 9) << 1;
        }
        uVar12 = uVar6 | uVar16;
        if (uVar12 == 0 && (uVar7 & 3) == 0) {
          local_30 = 0;
          uStack_28 = 0;
        }
        else {
          uVar4 = (uint)LZCOUNT(uVar7 & 3);
          if ((uVar7 & 3) == 0) {
            uVar4 = (int)LZCOUNT(uVar12) + 0x40;
          }
          uVar2 = uVar4 ^ 0x7f;
          if (uVar2 < 0x40) {
            uVar4 = uVar4 ^ 0x40;
            uVar12 = uVar12 << ((ulonglong)uVar4 & 0x3f);
            bVar5 = (uVar4 & 0x40) == 0;
            uVar16 = uVar12;
            if (bVar5) {
              uVar16 = (uVar7 & 3) << ((ulonglong)uVar4 & 0x3f) |
                       (uVar6 >> 1) >> ((ulonglong)uVar2 & 0x3f);
            }
            iVar9 = (int)uVar16;
            local_30 = 0;
            if (bVar5) {
              local_30 = uVar12;
            }
          }
          else {
            uVar6 = (uVar6 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar6 & 0x5555555555555555 | uVar16) << 1;
            uVar6 = (uVar6 & 0xcccccccccccccccc) >> 2 | (uVar6 & 0x3333333333333333) << 2;
            uVar6 = (uVar6 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar6 & 0xf0f0f0f0f0f0f0f) << 4;
            uVar6 = (uVar6 & 0xff00ff00ff00ff00) >> 8 | (uVar6 & 0xff00ff00ff00ff) << 8;
            uVar6 = (uVar6 & 0xffff0000ffff0000) >> 0x10 | (uVar6 & 0xffff0000ffff) << 0x10;
            uVar3 = uVar4 ^ 0x3f;
            uVar16 = (uVar7 & 3) >> ((ulonglong)uVar3 & 0x3f);
            uVar1 = (uint)LZCOUNT(uVar6 >> 0x20 | uVar6 << 0x20);
            if (uVar12 == 0) {
              uVar1 = (int)LZCOUNT(((uVar7 & 2) >> 1 | (uVar7 & 1) << 1) << 0x3e) + 0x40;
            }
            bVar5 = (uVar3 & 0x40) == 0;
            uVar6 = uVar16;
            if (bVar5) {
              uVar6 = ((uVar7 & 3) << 1) << ((ulonglong)uVar4 & 0x3f) |
                      uVar12 >> ((ulonglong)uVar3 & 0x3f);
            }
            uVar7 = 0;
            if (bVar5) {
              uVar7 = uVar16;
            }
            if (uVar6 == 0xffffffffffffffff) {
              uVar7 = uVar7 + 1;
            }
            iVar9 = (int)(uVar7 >> 1);
            local_30 = (uVar6 + 1 >> 1 | uVar7 << 0x3f) &
                       ((ulonglong)(uVar1 == (uVar3 & 0x7f)) ^ 0xffffffffffffffff);
          }
          local_30 = local_30 | 0x8000000000000000;
          uStack_28 = (ulonglong)(uVar2 + 0x3fff + iVar9) & 0xffff;
        }
        FUN_18000a3bc(&local_20,&local_30,uVar8);
        uVar6 = (ulonglong)local_18;
        goto LAB_18001ce50;
      }
      uVar8 = (uint)*param_1;
      if (uVar8 == 0) {
LAB_18001cc38:
        uVar6 = 0;
        local_20 = 0;
        goto LAB_18001ce50;
      }
      uVar4 = (uint)LZCOUNT(uVar8) | 0x20;
      local_20 = (ulonglong)uVar8 << uVar4;
      uVar8 = ((uint)LZCOUNT(uVar8) ^ 0x1f) + 0x3fff + ((uVar8 >> 1) >> (uVar4 ^ 0x3f)) & 0xffff;
LAB_18001cb78:
      uVar6 = (ulonglong)uVar8;
      local_20 = local_20 | 0x8000000000000000;
      goto LAB_18001ce50;
    }
  }
  else {
    if (uVar6 != 2) {
      if (uVar6 == 3) {
        uVar16 = *(ulonglong *)((longlong)param_1 + 4) >> 0x20;
        uVar7 = (ulonglong)(uint)*param_1 | *(ulonglong *)((longlong)param_1 + 4) << 0x20;
        uVar6 = 0;
        if (uVar7 == 0 && uVar16 == 0) goto LAB_18001cbe4;
      }
      else {
        if (uVar6 != 4) goto LAB_18001cbec;
        uVar16 = param_1[1];
        uVar7 = *param_1;
        if (((int)*param_1 == 0 && (uVar16 & 0xffffffff) == 0) &&
            (*(int *)((longlong)param_1 + 4) == 0 && (int)(uVar16 >> 0x20) == 0))
        goto LAB_18001cc38;
      }
      uVar8 = (uint)LZCOUNT(uVar16);
      if (uVar16 == 0) {
        uVar8 = (int)LZCOUNT(uVar7) + 0x40;
      }
      uVar4 = uVar8 ^ 0x7f;
      if (uVar4 < 0x40) {
        uVar8 = uVar8 ^ 0x40;
        uVar12 = uVar7 << ((ulonglong)uVar8 & 0x3f);
        bVar5 = (uVar8 & 0x40) == 0;
        uVar6 = uVar12;
        if (bVar5) {
          uVar6 = uVar16 << ((ulonglong)uVar8 & 0x3f) | (uVar7 >> 1) >> ((ulonglong)uVar4 & 0x3f);
        }
        uVar8 = (uint)uVar6;
        local_20 = 0;
        if (bVar5) {
          local_20 = uVar12;
        }
      }
      else {
        uVar6 = (uVar16 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar16 & 0x5555555555555555) << 1;
        uVar6 = (uVar6 & 0xcccccccccccccccc) >> 2 | (uVar6 & 0x3333333333333333) << 2;
        uVar6 = (uVar6 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar6 & 0xf0f0f0f0f0f0f0f) << 4;
        uVar6 = (uVar6 & 0xff00ff00ff00ff00) >> 8 | (uVar6 & 0xff00ff00ff00ff) << 8;
        uVar6 = (uVar6 & 0xffff0000ffff0000) >> 0x10 | (uVar6 & 0xffff0000ffff) << 0x10;
        uVar12 = (uVar7 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar7 & 0x5555555555555555) << 1;
        uVar12 = (uVar12 & 0xcccccccccccccccc) >> 2 | (uVar12 & 0x3333333333333333) << 2;
        uVar12 = (uVar12 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar12 & 0xf0f0f0f0f0f0f0f) << 4;
        uVar12 = (uVar12 & 0xff00ff00ff00ff00) >> 8 | (uVar12 & 0xff00ff00ff00ff) << 8;
        uVar12 = (uVar12 & 0xffff0000ffff0000) >> 0x10 | (uVar12 & 0xffff0000ffff) << 0x10;
        uVar1 = uVar8 ^ 0x3f;
        uVar11 = uVar16 >> ((ulonglong)uVar1 & 0x3f);
        uVar2 = (uint)LZCOUNT(uVar12 >> 0x20 | uVar12 << 0x20);
        if (uVar7 == 0) {
          uVar2 = (int)LZCOUNT(uVar6 >> 0x20 | uVar6 << 0x20) + 0x40;
        }
        bVar5 = (uVar1 & 0x40) == 0;
        uVar6 = uVar11;
        if (bVar5) {
          uVar6 = (uVar16 << 1) << ((ulonglong)uVar8 & 0x3f) | uVar7 >> ((ulonglong)uVar1 & 0x3f);
        }
        uVar7 = 0;
        if (bVar5) {
          uVar7 = uVar11;
        }
        if (uVar6 == 0xffffffffffffffff) {
          uVar7 = uVar7 + 1;
        }
        uVar8 = (uint)(uVar7 >> 1) & 0x7fff;
        local_20 = (uVar6 + 1 >> 1 | uVar7 << 0x3f) &
                   ((ulonglong)(uVar2 == (uVar1 & 0x7f)) ^ 0xffffffffffffffff);
      }
      uVar6 = (ulonglong)(uVar4 + 0x3fff + uVar8 & 0xffff);
      local_20 = local_20 | 0x8000000000000000;
      goto LAB_18001ce50;
    }
    uVar7 = *param_1;
    uVar6 = 0;
    if (uVar7 != 0) {
      uVar12 = LZCOUNT(uVar7);
      uVar16 = uVar7 << (uVar12 & 0x3f);
      bVar5 = (uVar12 & 0x40) == 0;
      uVar6 = uVar16;
      if (bVar5) {
        uVar6 = (uVar7 >> 1) >> ((ulonglong)~(uint)uVar12 & 0x3f);
      }
      local_20 = 0;
      if (bVar5) {
        local_20 = uVar16;
      }
      uVar8 = ((uint)uVar12 ^ 0x3f) + ((int)uVar6 + 0x3fffU & 0xffff);
      goto LAB_18001cb78;
    }
  }
LAB_18001cbe4:
  local_20 = uVar6;
  uVar6 = 0;
LAB_18001ce50:
  auVar17._8_8_ = uVar6 & 0xffff;
  auVar17._0_8_ = local_20;
  return auVar17;
}

