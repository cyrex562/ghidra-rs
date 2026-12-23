
undefined1  [16] FUN_18001debc(ulonglong *param_1,ulonglong param_2)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  uint uVar4;
  bool bVar5;
  int iVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  longlong lVar11;
  longlong lVar12;
  uint uVar13;
  uint uVar14;
  ulonglong uVar15;
  ulonglong *puVar16;
  ulonglong uVar17;
  undefined1 auVar18 [16];
  ulonglong local_30;
  ulonglong uStack_28;
  ulonglong local_20;
  ushort local_18;
  
  uVar13 = 1;
  if ((param_2 != 0) &&
     (uVar14 = 1 << (ulonglong)
                    (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar13 = uVar14 & 0x1ffff, (uVar14 & 0x1fff0) != 0)) {
    uVar13 = 0x10;
  }
  uVar14 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar14 = uVar14 + 1;
  }
  uVar13 = (uVar14 + uVar13) - 1 & -uVar13;
  uVar14 = uVar13 >> 2;
  uVar7 = (ulonglong)uVar14 & 0x3fff;
  lVar12 = uVar7 - 1;
  if (lVar12 == 0 || (uVar14 & 0x3fff) == 0) {
    if ((uVar14 & 0x3fff) == 0) {
LAB_18001dfa0:
      local_20 = uVar7;
      uVar7 = 0;
      goto LAB_18001e32c;
    }
    if (uVar7 != 1) {
LAB_18001e07c:
      uVar7 = (ulonglong)uVar13 & 0xffff;
      iVar6 = (int)uVar7;
      if (iVar6 == 0) {
        lVar11 = 0;
      }
      else {
        uVar13 = *(int *)((longlong)param_1 + lVar12 * 4) >> 0x1f;
        lVar11 = 0;
        do {
          uVar14 = *(uint *)((longlong)param_1 + lVar12 * 4);
          lVar11 = lVar11 + LZCOUNT(uVar14 ^ uVar13);
          if (uVar14 != uVar13) break;
          bVar5 = lVar12 != 0;
          lVar12 = lVar12 + -1;
        } while (bVar5);
      }
      uVar9 = (uVar7 << 3 | 1) - lVar11;
      uVar7 = 0;
      if (0x42 < uVar9) {
        uVar7 = uVar9 - 0x43;
      }
      uVar9 = uVar7 >> 5;
      uVar13 = (uint)uVar7;
      if (uVar9 != 0) {
        lVar12 = uVar9 << 2;
        puVar16 = param_1;
        do {
          if ((int)*puVar16 != 0) {
            uVar9 = 1;
            goto LAB_18001e1a0;
          }
          lVar12 = lVar12 + -4;
          puVar16 = (ulonglong *)((longlong)puVar16 + 4);
        } while (lVar12 != 0);
      }
      uVar9 = (ulonglong)
              ((*(uint *)((longlong)param_1 + uVar9 * 4) &
               (-1 << (ulonglong)(uVar13 & 0x1f) ^ 0xffffffffU)) != 0);
LAB_18001e1a0:
      uVar17 = uVar7 & 7;
      if (iVar6 == 0) {
        param_1 = (ulonglong *)0x1;
      }
      puVar16 = (ulonglong *)((longlong)param_1 + (uVar7 >> 3));
      uVar7 = (ulonglong)(byte)((byte)puVar16[1] >> uVar17);
      uVar17 = ((ulonglong)(byte)puVar16[1] << 1) << ((ulonglong)~(uint)uVar17 & 0x3f) |
               *puVar16 >> uVar17;
      if (5 < (uVar13 & 7)) {
        uVar14 = uVar13 + 3 & 7;
        uVar4 = 0x43 - uVar14;
        uVar10 = (ulonglong)*(byte *)((longlong)puVar16 + 9) << ((ulonglong)uVar4 & 0x3f);
        bVar5 = (uVar4 & 0x40) == 0;
        uVar8 = uVar10;
        if (bVar5) {
          uVar8 = (ulonglong)
                  (byte)((*(byte *)((longlong)puVar16 + 9) >> 1) >>
                        ((ulonglong)(uVar14 - 0x44) & 0x3f));
        }
        uVar3 = 0;
        if (bVar5) {
          uVar3 = uVar10;
        }
        uVar7 = uVar8 | uVar7;
        uVar17 = uVar3 | uVar17;
      }
      uVar8 = uVar17 | uVar9;
      if (uVar8 == 0 && (uVar7 & 7) == 0) {
        uStack_28 = 0;
        local_30 = 0;
      }
      else {
        uVar10 = uVar7 >> 2 & 1;
        uVar15 = -uVar10;
        uVar3 = (longlong)(uVar7 << 0x3d) >> 0x3d;
        uVar10 = (uVar8 ^ uVar15) + uVar10;
        uVar15 = (uVar15 ^ (longlong)(uVar7 << 0x3d) >> 0x3d) -
                 (uVar15 + ((uVar8 ^ uVar15) < uVar15));
        uVar14 = (uint)LZCOUNT(uVar15);
        if (uVar15 == 0) {
          uVar14 = (int)LZCOUNT(uVar10) + 0x40;
        }
        uVar4 = uVar14 ^ 0x7f;
        if (uVar4 < 0x40) {
          uVar14 = uVar14 ^ 0x40;
          uVar17 = uVar10 << ((ulonglong)uVar14 & 0x3f);
          bVar5 = (uVar14 & 0x40) == 0;
          uVar9 = uVar17;
          if (bVar5) {
            uVar9 = uVar15 << ((ulonglong)uVar14 & 0x3f) |
                    (uVar10 >> 1) >> ((ulonglong)uVar4 & 0x3f);
          }
          uVar14 = (uint)uVar9;
          local_30 = 0;
          if (bVar5) {
            local_30 = uVar17;
          }
        }
        else {
          uVar3 = (uVar3 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar3 & 0x5555555555555555) << 1;
          uVar3 = (uVar3 & 0xcccccccccccccccc) >> 2 | (uVar3 & 0x3333333333333333) << 2;
          uVar3 = (uVar3 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar3 & 0xf0f0f0f0f0f0f0f) << 4;
          uVar3 = (uVar3 & 0xff00ff00ff00ff00) >> 8 | (uVar3 & 0xff00ff00ff00ff) << 8;
          uVar3 = (uVar3 & 0xffff0000ffff0000) >> 0x10 | (uVar3 & 0xffff0000ffff) << 0x10;
          uVar9 = (uVar17 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar17 & 0x5555555555555555 | uVar9) << 1;
          uVar9 = (uVar9 & 0xcccccccccccccccc) >> 2 | (uVar9 & 0x3333333333333333) << 2;
          uVar9 = (uVar9 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar9 & 0xf0f0f0f0f0f0f0f) << 4;
          uVar9 = (uVar9 & 0xff00ff00ff00ff00) >> 8 | (uVar9 & 0xff00ff00ff00ff) << 8;
          uVar9 = (uVar9 & 0xffff0000ffff0000) >> 0x10 | (uVar9 & 0xffff0000ffff) << 0x10;
          uVar2 = uVar14 ^ 0x3f;
          uVar17 = uVar15 >> ((ulonglong)uVar2 & 0x3f);
          uVar1 = (uint)LZCOUNT(uVar9 >> 0x20 | uVar9 << 0x20);
          if (uVar8 == 0) {
            uVar1 = (int)LZCOUNT(uVar3 >> 0x20 | uVar3 << 0x20) + 0x40;
          }
          bVar5 = (uVar2 & 0x40) == 0;
          uVar9 = uVar17;
          if (bVar5) {
            uVar9 = uVar15 * 2 << ((ulonglong)uVar14 & 0x3f) | uVar10 >> ((ulonglong)uVar2 & 0x3f);
          }
          uVar8 = 0;
          if (bVar5) {
            uVar8 = uVar17;
          }
          if (uVar9 == 0xffffffffffffffff) {
            uVar8 = uVar8 + 1;
          }
          uVar14 = (uint)(uVar8 >> 1) & 0x7fff;
          local_30 = (uVar9 + 1 >> 1 | uVar8 << 0x3f) &
                     ((ulonglong)(uVar1 == (uVar2 & 0x7f)) ^ 0xffffffffffffffff);
        }
        local_30 = local_30 | 0x8000000000000000;
        uStack_28 = (ulonglong)
                    (uVar4 + 0x3fff + uVar14 |
                    (uint)((longlong)(uVar7 << 0x3d) >> 0x3d) & 0xffff8000) & 0xffff;
      }
      FUN_18000a3bc(&local_20,&local_30,uVar13);
      uVar7 = (ulonglong)local_18;
      goto LAB_18001e32c;
    }
    uVar13 = (uint)*param_1;
    if (uVar13 == 0) {
      uVar7 = 0;
      local_20 = 0;
      goto LAB_18001e32c;
    }
    uVar14 = -uVar13;
    if (-1 < (int)uVar13) {
      uVar14 = uVar13;
    }
    uVar4 = (uint)LZCOUNT(uVar14) | 0x20;
    local_20 = (ulonglong)uVar14 << uVar4;
    uVar13 = ((uint)LZCOUNT(uVar14) ^ 0x1f) + 0x3fff + ((uVar14 >> 1) >> (uVar4 ^ 0x3f)) |
             (uVar13 >> 0x1f) << 0xf;
  }
  else {
    if (uVar7 != 2) {
      if (uVar7 == 3) {
        uVar7 = *param_1;
        if (uVar7 == 0 && (int)param_1[1] == 0) goto LAB_18001e0b8;
        uVar9 = (ulonglong)(int)param_1[1];
      }
      else {
        if (uVar7 != 4) goto LAB_18001e07c;
        uVar7 = *param_1;
        uVar9 = param_1[1];
        if (uVar7 == 0 && uVar9 == 0) {
          uVar7 = 0;
          goto LAB_18001dfa0;
        }
      }
      uVar8 = (longlong)uVar9 >> 0x3f;
      uVar17 = (uVar7 ^ uVar8) - uVar8;
      uVar8 = (uVar9 ^ uVar8) - (uVar8 + ((uVar7 ^ uVar8) < uVar8));
      uVar13 = (uint)LZCOUNT(uVar8);
      if (uVar8 == 0) {
        uVar13 = (int)LZCOUNT(uVar17) + 0x40;
      }
      uVar14 = uVar13 ^ 0x7f;
      if (uVar14 < 0x40) {
        uVar13 = uVar13 ^ 0x40;
        uVar10 = uVar17 << ((ulonglong)uVar13 & 0x3f);
        bVar5 = (uVar13 & 0x40) == 0;
        uVar7 = uVar10;
        if (bVar5) {
          uVar7 = uVar8 << ((ulonglong)uVar13 & 0x3f) | (uVar17 >> 1) >> ((ulonglong)uVar14 & 0x3f);
        }
        uVar13 = (uint)uVar7;
        local_20 = 0;
        if (bVar5) {
          local_20 = uVar10;
        }
      }
      else {
        uVar10 = (uVar9 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar9 & 0x5555555555555555) << 1;
        uVar10 = (uVar10 & 0xcccccccccccccccc) >> 2 | (uVar10 & 0x3333333333333333) << 2;
        uVar10 = (uVar10 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar10 & 0xf0f0f0f0f0f0f0f) << 4;
        uVar10 = (uVar10 & 0xff00ff00ff00ff00) >> 8 | (uVar10 & 0xff00ff00ff00ff) << 8;
        uVar10 = (uVar10 & 0xffff0000ffff0000) >> 0x10 | (uVar10 & 0xffff0000ffff) << 0x10;
        uVar3 = (uVar7 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar7 & 0x5555555555555555) << 1;
        uVar3 = (uVar3 & 0xcccccccccccccccc) >> 2 | (uVar3 & 0x3333333333333333) << 2;
        uVar3 = (uVar3 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar3 & 0xf0f0f0f0f0f0f0f) << 4;
        uVar3 = (uVar3 & 0xff00ff00ff00ff00) >> 8 | (uVar3 & 0xff00ff00ff00ff) << 8;
        uVar3 = (uVar3 & 0xffff0000ffff0000) >> 0x10 | (uVar3 & 0xffff0000ffff) << 0x10;
        uVar1 = uVar13 ^ 0x3f;
        uVar15 = uVar8 >> ((ulonglong)uVar1 & 0x3f);
        uVar4 = (uint)LZCOUNT(uVar3 >> 0x20 | uVar3 << 0x20);
        if (uVar7 == 0) {
          uVar4 = (int)LZCOUNT(uVar10 >> 0x20 | uVar10 << 0x20) + 0x40;
        }
        bVar5 = (uVar1 & 0x40) == 0;
        uVar7 = uVar15;
        if (bVar5) {
          uVar7 = uVar8 * 2 << ((ulonglong)uVar13 & 0x3f) | uVar17 >> ((ulonglong)uVar1 & 0x3f);
        }
        uVar17 = 0;
        if (bVar5) {
          uVar17 = uVar15;
        }
        if (uVar7 == 0xffffffffffffffff) {
          uVar17 = uVar17 + 1;
        }
        uVar13 = (uint)(uVar17 >> 1) & 0x7fff;
        local_20 = (uVar7 + 1 >> 1 | uVar17 << 0x3f) &
                   ((ulonglong)(uVar4 == (uVar1 & 0x7f)) ^ 0xffffffffffffffff);
      }
      uVar7 = (ulonglong)
              ((uVar14 + 0x3fff + uVar13 | (uint)((longlong)uVar9 >> 0x3f) & 0xffff8000) & 0xffff);
      local_20 = local_20 | 0x8000000000000000;
      goto LAB_18001e32c;
    }
    uVar7 = *param_1;
    if (uVar7 == 0) {
LAB_18001e0b8:
      uVar7 = 0;
      local_20 = 0;
      goto LAB_18001e32c;
    }
    uVar9 = -uVar7;
    if (-1 < (longlong)uVar7) {
      uVar9 = uVar7;
    }
    uVar8 = LZCOUNT(uVar9);
    uVar17 = uVar9 << (uVar8 & 0x3f);
    bVar5 = (uVar8 & 0x40) == 0;
    uVar7 = uVar17;
    if (bVar5) {
      uVar7 = (uVar9 >> 1) >> ((ulonglong)~(uint)uVar8 & 0x3f);
    }
    local_20 = 0;
    if (bVar5) {
      local_20 = uVar17;
    }
    uVar13 = (int)uVar7 + ((uint)uVar8 ^ 0x3f) + 0x3fff |
             *(uint *)((longlong)param_1 + 4) >> 0x10 & 0x8000;
  }
  uVar7 = (ulonglong)(uVar13 & 0xffff);
  local_20 = local_20 | 0x8000000000000000;
LAB_18001e32c:
  auVar18._8_8_ = uVar7;
  auVar18._0_8_ = local_20;
  return auVar18;
}

