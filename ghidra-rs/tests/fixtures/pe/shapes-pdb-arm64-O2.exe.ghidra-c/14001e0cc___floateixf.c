
compiler_rt_f80__struct_2_Abi __floateixf(uchar *param_1,ulong64 param_2)

{
  ulonglong *puVar1;
  uint uVar2;
  uint uVar3;
  ulonglong uVar4;
  uint uVar5;
  bool bVar6;
  int iVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  longlong lVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  longlong lVar13;
  longlong lVar14;
  uint uVar15;
  uint uVar16;
  ulonglong uVar17;
  int *piVar18;
  ulonglong uVar19;
  compiler_rt_f80__struct_2_Abi cVar20;
  ulonglong local_30;
  ulonglong uStack_28;
  ulonglong local_20;
  ushort local_18;
  
  uVar15 = 1;
  if ((param_2 != 0) &&
     (uVar16 = 1 << (ulonglong)
                    (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar15 = uVar16 & 0x1ffff, (uVar16 & 0x1fff0) != 0)) {
    uVar15 = 0x10;
  }
  uVar16 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar16 = uVar16 + 1;
  }
  uVar15 = (uVar16 + uVar15) - 1 & -uVar15;
  uVar16 = uVar15 >> 2;
  uVar8 = (ulonglong)uVar16 & 0x3fff;
  lVar14 = uVar8 - 1;
  if (lVar14 == 0 || (uVar16 & 0x3fff) == 0) {
    if ((uVar16 & 0x3fff) == 0) {
LAB_14001e1b0:
      local_20 = uVar8;
      uVar8 = 0;
      goto LAB_14001e53c;
    }
    if (uVar8 != 1) {
LAB_14001e28c:
      uVar8 = (ulonglong)uVar15 & 0xffff;
      iVar7 = (int)uVar8;
      if (iVar7 == 0) {
        lVar13 = 0;
      }
      else {
        lVar13 = 0;
        lVar10 = lVar14;
        do {
          lVar13 = lVar13 + LZCOUNT(*(uint *)(param_1 + lVar10 * 4) ^
                                    *(int *)(param_1 + lVar14 * 4) >> 0x1f);
          if (*(uint *)(param_1 + lVar10 * 4) != *(int *)(param_1 + lVar14 * 4) >> 0x1f) break;
          bVar6 = lVar10 != 0;
          lVar10 = lVar10 + -1;
        } while (bVar6);
      }
      uVar11 = (uVar8 << 3 | 1) - lVar13;
      uVar8 = 0;
      if (0x42 < uVar11) {
        uVar8 = uVar11 - 0x43;
      }
      uVar11 = uVar8 >> 5;
      uVar15 = (uint)uVar8;
      if (uVar11 != 0) {
        lVar14 = uVar11 << 2;
        piVar18 = (int *)param_1;
        do {
          if (*piVar18 != 0) {
            uVar11 = 1;
            goto LAB_14001e3b0;
          }
          lVar14 = lVar14 + -4;
          piVar18 = piVar18 + 1;
        } while (lVar14 != 0);
      }
      uVar11 = (ulonglong)
               ((*(uint *)(param_1 + uVar11 * 4) & (-1 << (ulonglong)(uVar15 & 0x1f) ^ 0xffffffffU))
               != 0);
LAB_14001e3b0:
      uVar19 = uVar8 & 7;
      if (iVar7 == 0) {
        param_1 = (uchar *)0x1;
      }
      puVar1 = (ulonglong *)(param_1 + (uVar8 >> 3));
      uVar8 = (ulonglong)(byte)((byte)puVar1[1] >> uVar19);
      uVar19 = ((ulonglong)(byte)puVar1[1] << 1) << ((ulonglong)~(uint)uVar19 & 0x3f) |
               *puVar1 >> uVar19;
      if (5 < (uVar15 & 7)) {
        uVar16 = uVar15 + 3 & 7;
        uVar5 = 0x43 - uVar16;
        uVar12 = (ulonglong)*(byte *)((longlong)puVar1 + 9) << ((ulonglong)uVar5 & 0x3f);
        bVar6 = (uVar5 & 0x40) == 0;
        uVar9 = uVar12;
        if (bVar6) {
          uVar9 = (ulonglong)
                  (byte)((*(byte *)((longlong)puVar1 + 9) >> 1) >>
                        ((ulonglong)(uVar16 - 0x44) & 0x3f));
        }
        uVar4 = 0;
        if (bVar6) {
          uVar4 = uVar12;
        }
        uVar8 = uVar9 | uVar8;
        uVar19 = uVar4 | uVar19;
      }
      uVar9 = uVar19 | uVar11;
      if (uVar9 == 0 && (uVar8 & 7) == 0) {
        uStack_28 = 0;
        local_30 = 0;
      }
      else {
        uVar12 = uVar8 >> 2 & 1;
        uVar17 = -uVar12;
        uVar4 = (longlong)(uVar8 << 0x3d) >> 0x3d;
        uVar12 = (uVar9 ^ uVar17) + uVar12;
        uVar17 = (uVar17 ^ (longlong)(uVar8 << 0x3d) >> 0x3d) -
                 (uVar17 + ((uVar9 ^ uVar17) < uVar17));
        uVar16 = (uint)LZCOUNT(uVar17);
        if (uVar17 == 0) {
          uVar16 = (int)LZCOUNT(uVar12) + 0x40;
        }
        uVar5 = uVar16 ^ 0x7f;
        if (uVar5 < 0x40) {
          uVar16 = uVar16 ^ 0x40;
          uVar19 = uVar12 << ((ulonglong)uVar16 & 0x3f);
          bVar6 = (uVar16 & 0x40) == 0;
          uVar11 = uVar19;
          if (bVar6) {
            uVar11 = uVar17 << ((ulonglong)uVar16 & 0x3f) |
                     (uVar12 >> 1) >> ((ulonglong)uVar5 & 0x3f);
          }
          uVar16 = (uint)uVar11;
          local_30 = 0;
          if (bVar6) {
            local_30 = uVar19;
          }
        }
        else {
          uVar4 = (uVar4 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar4 & 0x5555555555555555) << 1;
          uVar4 = (uVar4 & 0xcccccccccccccccc) >> 2 | (uVar4 & 0x3333333333333333) << 2;
          uVar4 = (uVar4 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar4 & 0xf0f0f0f0f0f0f0f) << 4;
          uVar4 = (uVar4 & 0xff00ff00ff00ff00) >> 8 | (uVar4 & 0xff00ff00ff00ff) << 8;
          uVar4 = (uVar4 & 0xffff0000ffff0000) >> 0x10 | (uVar4 & 0xffff0000ffff) << 0x10;
          uVar11 = (uVar19 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar19 & 0x5555555555555555 | uVar11) << 1;
          uVar11 = (uVar11 & 0xcccccccccccccccc) >> 2 | (uVar11 & 0x3333333333333333) << 2;
          uVar11 = (uVar11 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar11 & 0xf0f0f0f0f0f0f0f) << 4;
          uVar11 = (uVar11 & 0xff00ff00ff00ff00) >> 8 | (uVar11 & 0xff00ff00ff00ff) << 8;
          uVar11 = (uVar11 & 0xffff0000ffff0000) >> 0x10 | (uVar11 & 0xffff0000ffff) << 0x10;
          uVar3 = uVar16 ^ 0x3f;
          uVar19 = uVar17 >> ((ulonglong)uVar3 & 0x3f);
          uVar2 = (uint)LZCOUNT(uVar11 >> 0x20 | uVar11 << 0x20);
          if (uVar9 == 0) {
            uVar2 = (int)LZCOUNT(uVar4 >> 0x20 | uVar4 << 0x20) + 0x40;
          }
          bVar6 = (uVar3 & 0x40) == 0;
          uVar11 = uVar19;
          if (bVar6) {
            uVar11 = uVar17 * 2 << ((ulonglong)uVar16 & 0x3f) | uVar12 >> ((ulonglong)uVar3 & 0x3f);
          }
          uVar9 = 0;
          if (bVar6) {
            uVar9 = uVar19;
          }
          if (uVar11 == 0xffffffffffffffff) {
            uVar9 = uVar9 + 1;
          }
          uVar16 = (uint)(uVar9 >> 1) & 0x7fff;
          local_30 = (uVar11 + 1 >> 1 | uVar9 << 0x3f) &
                     ((ulonglong)(uVar2 == (uVar3 & 0x7f)) ^ 0xffffffffffffffff);
        }
        local_30 = local_30 | 0x8000000000000000;
        uStack_28 = (ulonglong)
                    (uVar5 + 0x3fff + uVar16 |
                    (uint)((longlong)(uVar8 << 0x3d) >> 0x3d) & 0xffff8000) & 0xffff;
      }
      ldexp__func_48((float10 *)&local_20,(float10 *)&local_30,uVar15);
      uVar8 = (ulonglong)local_18;
      goto LAB_14001e53c;
    }
    uVar15 = *(uint *)param_1;
    if (uVar15 == 0) {
      uVar8 = 0;
      local_20 = 0;
      goto LAB_14001e53c;
    }
    uVar16 = -uVar15;
    if (-1 < (int)uVar15) {
      uVar16 = uVar15;
    }
    uVar5 = (uint)LZCOUNT(uVar16) | 0x20;
    local_20 = (ulonglong)uVar16 << uVar5;
    uVar15 = ((uint)LZCOUNT(uVar16) ^ 0x1f) + 0x3fff + ((uVar16 >> 1) >> (uVar5 ^ 0x3f)) |
             (uVar15 >> 0x1f) << 0xf;
  }
  else {
    if (uVar8 != 2) {
      if (uVar8 == 3) {
        uVar8 = *(ulonglong *)param_1;
        if (uVar8 == 0 && *(int *)(param_1 + 8) == 0) goto LAB_14001e2c8;
        uVar11 = (ulonglong)*(int *)(param_1 + 8);
      }
      else {
        if (uVar8 != 4) goto LAB_14001e28c;
        uVar8 = *(ulonglong *)param_1;
        uVar11 = *(ulonglong *)(param_1 + 8);
        if (uVar8 == 0 && uVar11 == 0) {
          uVar8 = 0;
          goto LAB_14001e1b0;
        }
      }
      uVar9 = (longlong)uVar11 >> 0x3f;
      uVar19 = (uVar8 ^ uVar9) - uVar9;
      uVar9 = (uVar11 ^ uVar9) - (uVar9 + ((uVar8 ^ uVar9) < uVar9));
      uVar15 = (uint)LZCOUNT(uVar9);
      if (uVar9 == 0) {
        uVar15 = (int)LZCOUNT(uVar19) + 0x40;
      }
      uVar16 = uVar15 ^ 0x7f;
      if (uVar16 < 0x40) {
        uVar15 = uVar15 ^ 0x40;
        uVar12 = uVar19 << ((ulonglong)uVar15 & 0x3f);
        bVar6 = (uVar15 & 0x40) == 0;
        uVar8 = uVar12;
        if (bVar6) {
          uVar8 = uVar9 << ((ulonglong)uVar15 & 0x3f) | (uVar19 >> 1) >> ((ulonglong)uVar16 & 0x3f);
        }
        uVar15 = (uint)uVar8;
        local_20 = 0;
        if (bVar6) {
          local_20 = uVar12;
        }
      }
      else {
        uVar12 = (uVar11 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar11 & 0x5555555555555555) << 1;
        uVar12 = (uVar12 & 0xcccccccccccccccc) >> 2 | (uVar12 & 0x3333333333333333) << 2;
        uVar12 = (uVar12 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar12 & 0xf0f0f0f0f0f0f0f) << 4;
        uVar12 = (uVar12 & 0xff00ff00ff00ff00) >> 8 | (uVar12 & 0xff00ff00ff00ff) << 8;
        uVar12 = (uVar12 & 0xffff0000ffff0000) >> 0x10 | (uVar12 & 0xffff0000ffff) << 0x10;
        uVar4 = (uVar8 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar8 & 0x5555555555555555) << 1;
        uVar4 = (uVar4 & 0xcccccccccccccccc) >> 2 | (uVar4 & 0x3333333333333333) << 2;
        uVar4 = (uVar4 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar4 & 0xf0f0f0f0f0f0f0f) << 4;
        uVar4 = (uVar4 & 0xff00ff00ff00ff00) >> 8 | (uVar4 & 0xff00ff00ff00ff) << 8;
        uVar4 = (uVar4 & 0xffff0000ffff0000) >> 0x10 | (uVar4 & 0xffff0000ffff) << 0x10;
        uVar2 = uVar15 ^ 0x3f;
        uVar17 = uVar9 >> ((ulonglong)uVar2 & 0x3f);
        uVar5 = (uint)LZCOUNT(uVar4 >> 0x20 | uVar4 << 0x20);
        if (uVar8 == 0) {
          uVar5 = (int)LZCOUNT(uVar12 >> 0x20 | uVar12 << 0x20) + 0x40;
        }
        bVar6 = (uVar2 & 0x40) == 0;
        uVar8 = uVar17;
        if (bVar6) {
          uVar8 = uVar9 * 2 << ((ulonglong)uVar15 & 0x3f) | uVar19 >> ((ulonglong)uVar2 & 0x3f);
        }
        uVar19 = 0;
        if (bVar6) {
          uVar19 = uVar17;
        }
        if (uVar8 == 0xffffffffffffffff) {
          uVar19 = uVar19 + 1;
        }
        uVar15 = (uint)(uVar19 >> 1) & 0x7fff;
        local_20 = (uVar8 + 1 >> 1 | uVar19 << 0x3f) &
                   ((ulonglong)(uVar5 == (uVar2 & 0x7f)) ^ 0xffffffffffffffff);
      }
      uVar8 = (ulonglong)
              ((uVar16 + 0x3fff + uVar15 | (uint)((longlong)uVar11 >> 0x3f) & 0xffff8000) & 0xffff);
      local_20 = local_20 | 0x8000000000000000;
      goto LAB_14001e53c;
    }
    uVar8 = *(ulonglong *)param_1;
    if (uVar8 == 0) {
LAB_14001e2c8:
      uVar8 = 0;
      local_20 = 0;
      goto LAB_14001e53c;
    }
    uVar11 = -uVar8;
    if (-1 < (longlong)uVar8) {
      uVar11 = uVar8;
    }
    uVar9 = LZCOUNT(uVar11);
    uVar19 = uVar11 << (uVar9 & 0x3f);
    bVar6 = (uVar9 & 0x40) == 0;
    uVar8 = uVar19;
    if (bVar6) {
      uVar8 = (uVar11 >> 1) >> ((ulonglong)~(uint)uVar9 & 0x3f);
    }
    local_20 = 0;
    if (bVar6) {
      local_20 = uVar19;
    }
    uVar15 = (int)uVar8 + ((uint)uVar9 ^ 0x3f) + 0x3fff | *(uint *)(param_1 + 4) >> 0x10 & 0x8000;
  }
  uVar8 = (ulonglong)(uVar15 & 0xffff);
  local_20 = local_20 | 0x8000000000000000;
LAB_14001e53c:
  cVar20._8_8_ = uVar8;
  cVar20.mantissa = local_20;
  return cVar20;
}

