
compiler_rt_f80__struct_2_Abi __floatuneixf(uchar *param_1,ulong64 param_2)

{
  ulonglong *puVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  bool bVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  uint uVar9;
  int iVar10;
  longlong lVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  longlong lVar14;
  int *piVar15;
  ulonglong uVar16;
  compiler_rt_f80__struct_2_Abi cVar17;
  ulonglong local_30;
  ulonglong uStack_28;
  ulonglong local_20;
  ushort local_18;
  
  uVar9 = 1;
  if ((param_2 != 0) &&
     (uVar5 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar9 = uVar5 & 0x1ffff, (uVar5 & 0x1fff0) != 0)) {
    uVar9 = 0x10;
  }
  uVar5 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar5 = uVar5 + 1;
  }
  uVar9 = (uVar5 + uVar9) - 1 & -uVar9;
  uVar5 = uVar9 >> 2;
  uVar7 = (ulonglong)uVar5 & 0x3fff;
  if (uVar7 - 1 == 0 || (uVar5 & 0x3fff) == 0) {
    if ((uVar5 & 0x3fff) != 0) {
      if (uVar7 != 1) {
LAB_14001cdfc:
        uVar8 = (ulonglong)uVar9 & 0xffff;
        if ((int)uVar8 == 0) {
          uVar7 = 0;
          if (0x41 < uVar8 * 8) {
            uVar7 = uVar8 * 8 - 0x42;
          }
        }
        else {
          piVar15 = (int *)(param_1 + uVar8);
          lVar14 = 0;
          lVar11 = uVar7 - 1;
          do {
            piVar15 = piVar15 + -1;
            lVar14 = lVar14 + LZCOUNT(*piVar15);
            if (*piVar15 != 0) break;
            bVar6 = lVar11 != 0;
            lVar11 = lVar11 + -1;
          } while (bVar6);
          uVar16 = uVar8 * 8 - lVar14;
          uVar7 = 0;
          if (0x41 < uVar16) {
            uVar7 = uVar16 - 0x42;
          }
        }
        uVar16 = uVar7 >> 5;
        uVar9 = (uint)uVar7;
        if (uVar16 != 0) {
          lVar14 = uVar16 << 2;
          piVar15 = (int *)param_1;
          do {
            if (*piVar15 != 0) {
              uVar16 = 1;
              goto LAB_14001cf1c;
            }
            lVar14 = lVar14 + -4;
            piVar15 = piVar15 + 1;
          } while (lVar14 != 0);
        }
        uVar16 = (ulonglong)
                 ((*(uint *)(param_1 + uVar16 * 4) & (-1 << (ulonglong)(uVar9 & 0x1f) ^ 0xffffffffU)
                  ) != 0);
LAB_14001cf1c:
        uVar13 = uVar7 & 7;
        if ((int)uVar8 == 0) {
          param_1 = (uchar *)0x1;
        }
        puVar1 = (ulonglong *)(param_1 + (uVar7 >> 3));
        uVar8 = (ulonglong)(byte)((byte)puVar1[1] >> uVar13);
        uVar7 = ((ulonglong)(byte)puVar1[1] << 1) << ((ulonglong)~(uint)uVar13 & 0x3f) |
                *puVar1 >> uVar13;
        if ((~uVar9 & 7) == 0) {
          uVar8 = uVar8 | (ulonglong)*(byte *)((longlong)puVar1 + 9) << 1;
        }
        uVar13 = uVar7 | uVar16;
        if (uVar13 == 0 && (uVar8 & 3) == 0) {
          local_30 = 0;
          uStack_28 = 0;
        }
        else {
          uVar5 = (uint)LZCOUNT(uVar8 & 3);
          if ((uVar8 & 3) == 0) {
            uVar5 = (int)LZCOUNT(uVar13) + 0x40;
          }
          uVar3 = uVar5 ^ 0x7f;
          if (uVar3 < 0x40) {
            uVar5 = uVar5 ^ 0x40;
            uVar13 = uVar13 << ((ulonglong)uVar5 & 0x3f);
            bVar6 = (uVar5 & 0x40) == 0;
            uVar16 = uVar13;
            if (bVar6) {
              uVar16 = (uVar8 & 3) << ((ulonglong)uVar5 & 0x3f) |
                       (uVar7 >> 1) >> ((ulonglong)uVar3 & 0x3f);
            }
            iVar10 = (int)uVar16;
            local_30 = 0;
            if (bVar6) {
              local_30 = uVar13;
            }
          }
          else {
            uVar7 = (uVar7 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar7 & 0x5555555555555555 | uVar16) << 1;
            uVar7 = (uVar7 & 0xcccccccccccccccc) >> 2 | (uVar7 & 0x3333333333333333) << 2;
            uVar7 = (uVar7 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar7 & 0xf0f0f0f0f0f0f0f) << 4;
            uVar7 = (uVar7 & 0xff00ff00ff00ff00) >> 8 | (uVar7 & 0xff00ff00ff00ff) << 8;
            uVar7 = (uVar7 & 0xffff0000ffff0000) >> 0x10 | (uVar7 & 0xffff0000ffff) << 0x10;
            uVar4 = uVar5 ^ 0x3f;
            uVar16 = (uVar8 & 3) >> ((ulonglong)uVar4 & 0x3f);
            uVar2 = (uint)LZCOUNT(uVar7 >> 0x20 | uVar7 << 0x20);
            if (uVar13 == 0) {
              uVar2 = (int)LZCOUNT(((uVar8 & 2) >> 1 | (uVar8 & 1) << 1) << 0x3e) + 0x40;
            }
            bVar6 = (uVar4 & 0x40) == 0;
            uVar7 = uVar16;
            if (bVar6) {
              uVar7 = ((uVar8 & 3) << 1) << ((ulonglong)uVar5 & 0x3f) |
                      uVar13 >> ((ulonglong)uVar4 & 0x3f);
            }
            uVar8 = 0;
            if (bVar6) {
              uVar8 = uVar16;
            }
            if (uVar7 == 0xffffffffffffffff) {
              uVar8 = uVar8 + 1;
            }
            iVar10 = (int)(uVar8 >> 1);
            local_30 = (uVar7 + 1 >> 1 | uVar8 << 0x3f) &
                       ((ulonglong)(uVar2 == (uVar4 & 0x7f)) ^ 0xffffffffffffffff);
          }
          local_30 = local_30 | 0x8000000000000000;
          uStack_28 = (ulonglong)(uVar3 + 0x3fff + iVar10) & 0xffff;
        }
        ldexp__func_48((float10 *)&local_20,(float10 *)&local_30,uVar9);
        uVar7 = (ulonglong)local_18;
        goto LAB_14001d060;
      }
      uVar9 = *(uint *)param_1;
      if (uVar9 == 0) {
LAB_14001ce48:
        uVar7 = 0;
        local_20 = 0;
        goto LAB_14001d060;
      }
      uVar5 = (uint)LZCOUNT(uVar9) | 0x20;
      local_20 = (ulonglong)uVar9 << uVar5;
      uVar9 = ((uint)LZCOUNT(uVar9) ^ 0x1f) + 0x3fff + ((uVar9 >> 1) >> (uVar5 ^ 0x3f)) & 0xffff;
LAB_14001cd88:
      uVar7 = (ulonglong)uVar9;
      local_20 = local_20 | 0x8000000000000000;
      goto LAB_14001d060;
    }
  }
  else {
    if (uVar7 != 2) {
      if (uVar7 == 3) {
        uVar16 = *(ulonglong *)(param_1 + 4) >> 0x20;
        uVar8 = (ulonglong)*(uint *)param_1 | *(ulonglong *)(param_1 + 4) << 0x20;
        uVar7 = 0;
        if (uVar8 == 0 && uVar16 == 0) goto LAB_14001cdf4;
      }
      else {
        if (uVar7 != 4) goto LAB_14001cdfc;
        uVar16 = *(ulonglong *)(param_1 + 8);
        uVar8 = *(ulonglong *)param_1;
        if ((*(int *)param_1 == 0 && (uVar16 & 0xffffffff) == 0) &&
            (*(int *)(param_1 + 4) == 0 && (int)(uVar16 >> 0x20) == 0)) goto LAB_14001ce48;
      }
      uVar9 = (uint)LZCOUNT(uVar16);
      if (uVar16 == 0) {
        uVar9 = (int)LZCOUNT(uVar8) + 0x40;
      }
      uVar5 = uVar9 ^ 0x7f;
      if (uVar5 < 0x40) {
        uVar9 = uVar9 ^ 0x40;
        uVar13 = uVar8 << ((ulonglong)uVar9 & 0x3f);
        bVar6 = (uVar9 & 0x40) == 0;
        uVar7 = uVar13;
        if (bVar6) {
          uVar7 = uVar16 << ((ulonglong)uVar9 & 0x3f) | (uVar8 >> 1) >> ((ulonglong)uVar5 & 0x3f);
        }
        uVar9 = (uint)uVar7;
        local_20 = 0;
        if (bVar6) {
          local_20 = uVar13;
        }
      }
      else {
        uVar7 = (uVar16 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar16 & 0x5555555555555555) << 1;
        uVar7 = (uVar7 & 0xcccccccccccccccc) >> 2 | (uVar7 & 0x3333333333333333) << 2;
        uVar7 = (uVar7 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar7 & 0xf0f0f0f0f0f0f0f) << 4;
        uVar7 = (uVar7 & 0xff00ff00ff00ff00) >> 8 | (uVar7 & 0xff00ff00ff00ff) << 8;
        uVar7 = (uVar7 & 0xffff0000ffff0000) >> 0x10 | (uVar7 & 0xffff0000ffff) << 0x10;
        uVar13 = (uVar8 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar8 & 0x5555555555555555) << 1;
        uVar13 = (uVar13 & 0xcccccccccccccccc) >> 2 | (uVar13 & 0x3333333333333333) << 2;
        uVar13 = (uVar13 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar13 & 0xf0f0f0f0f0f0f0f) << 4;
        uVar13 = (uVar13 & 0xff00ff00ff00ff00) >> 8 | (uVar13 & 0xff00ff00ff00ff) << 8;
        uVar13 = (uVar13 & 0xffff0000ffff0000) >> 0x10 | (uVar13 & 0xffff0000ffff) << 0x10;
        uVar2 = uVar9 ^ 0x3f;
        uVar12 = uVar16 >> ((ulonglong)uVar2 & 0x3f);
        uVar3 = (uint)LZCOUNT(uVar13 >> 0x20 | uVar13 << 0x20);
        if (uVar8 == 0) {
          uVar3 = (int)LZCOUNT(uVar7 >> 0x20 | uVar7 << 0x20) + 0x40;
        }
        bVar6 = (uVar2 & 0x40) == 0;
        uVar7 = uVar12;
        if (bVar6) {
          uVar7 = (uVar16 << 1) << ((ulonglong)uVar9 & 0x3f) | uVar8 >> ((ulonglong)uVar2 & 0x3f);
        }
        uVar8 = 0;
        if (bVar6) {
          uVar8 = uVar12;
        }
        if (uVar7 == 0xffffffffffffffff) {
          uVar8 = uVar8 + 1;
        }
        uVar9 = (uint)(uVar8 >> 1) & 0x7fff;
        local_20 = (uVar7 + 1 >> 1 | uVar8 << 0x3f) &
                   ((ulonglong)(uVar3 == (uVar2 & 0x7f)) ^ 0xffffffffffffffff);
      }
      uVar7 = (ulonglong)(uVar5 + 0x3fff + uVar9 & 0xffff);
      local_20 = local_20 | 0x8000000000000000;
      goto LAB_14001d060;
    }
    uVar8 = *(ulonglong *)param_1;
    uVar7 = 0;
    if (uVar8 != 0) {
      uVar13 = LZCOUNT(uVar8);
      uVar16 = uVar8 << (uVar13 & 0x3f);
      bVar6 = (uVar13 & 0x40) == 0;
      uVar7 = uVar16;
      if (bVar6) {
        uVar7 = (uVar8 >> 1) >> ((ulonglong)~(uint)uVar13 & 0x3f);
      }
      local_20 = 0;
      if (bVar6) {
        local_20 = uVar16;
      }
      uVar9 = ((uint)uVar13 ^ 0x3f) + ((int)uVar7 + 0x3fffU & 0xffff);
      goto LAB_14001cd88;
    }
  }
LAB_14001cdf4:
  local_20 = uVar7;
  uVar7 = 0;
LAB_14001d060:
  cVar17._8_8_ = uVar7 & 0xffff;
  cVar17.mantissa = local_20;
  return cVar17;
}

