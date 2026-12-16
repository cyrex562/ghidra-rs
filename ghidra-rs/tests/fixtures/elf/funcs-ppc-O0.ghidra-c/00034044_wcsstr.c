
____0_i32 wcsstr(i32 *haystack,i32 *needle)

{
  int iVar1;
  int iVar2;
  longlong lVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  longlong lVar6;
  ulonglong uVar7;
  int iVar8;
  int *piVar9;
  ulonglong uVar10;
  uint uVar12;
  ulonglong uVar11;
  longlong lVar13;
  ulonglong uVar14;
  longlong lVar15;
  ulonglong uVar16;
  int iStack_41c;
  uint local_418 [262];
  
  uVar5 = ZEXT48(needle);
  uVar4 = ZEXT48(haystack);
                    /* Unresolved local var: i32 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  lVar6 = uVar4 - 4;
  uVar10 = 0;
  do {
    uVar14 = uVar10;
    lVar6 = lVar6 + 4;
    uVar10 = uVar14 + 1;
  } while (*(int *)lVar6 != 0);
                    /* Unresolved local var: usize i@[???] */
  lVar6 = uVar5 - 4;
  uVar12 = 0xfffffffe;
  iVar8 = 0;
  uVar10 = 0xffffffffffffffff;
  do {
    lVar6 = lVar6 + 4;
    uVar12 = uVar12 + 2;
    iVar8 = iVar8 + -4;
    uVar10 = uVar10 + 1;
  } while (*(int *)lVar6 != 0);
                    /* Unresolved local var: usize[256] skip_table@[???]
                       Unresolved local var: usize i@[???] */
  if ((uVar10 & 0xffffffff) <= (uVar14 & 0xffffffff)) {
    if ((uVar10 & 0xffffffff) < 2) {
      if ((uVar10 & 0xffffffff) == 0) {
        uVar7 = 0;
LAB_00034294:
        return (____0_i32)((int)haystack + (int)((uVar7 & 0xffffffff) << 2));
      }
                    /* Unresolved local var: i32 c@[???]
                       Unresolved local var: usize j@[???] */
      lVar6 = uVar4 - 4;
      uVar7 = 0;
      do {
        lVar6 = lVar6 + 4;
        if (*(int *)lVar6 == *needle) goto LAB_00034294;
        uVar7 = uVar7 + 1;
        uVar14 = uVar14 - 1;
      } while (uVar14 != 0);
    }
    else if (((uVar14 & 0xffffffff) < 0x34) || ((uVar10 & 0xffffffff) < 5)) {
      lVar6 = (uVar10 & 0x3fffffff) * 4;
                    /* Unresolved local var: usize i@[???] */
      iVar8 = (int)lVar6;
      uVar7 = (uVar5 - uVar4 & 0xffffffff) >> 2;
      uVar14 = (uVar14 + 1) - uVar10;
      if ((uVar10 & 0xffffffff) < 5) {
        lVar15 = (uVar10 & 6) * 2;
        lVar13 = uVar4 - 4;
        iVar2 = (int)lVar15;
        lVar3 = uVar7 + 1;
        uVar10 = 0;
        lVar15 = lVar13 + lVar15;
        lVar6 = lVar6 + uVar4 + -8;
        do {
          lVar3 = lVar3 + -1;
          if (lVar3 == 0) goto LAB_00034294;
          iVar1 = (int)lVar13;
                    /* Unresolved local var: u32 x@[???]
                       Unresolved local var: usize n@[???] */
          lVar13 = lVar13 + 4;
          if ((((*needle == *(int *)(iVar1 + 4)) &&
               (*(int *)((int)needle + iVar8 + -4) == *(int *)((int)lVar6 + 4))) &&
              (*(int *)((int)needle + iVar2) == *(int *)((int)lVar15 + 4))) &&
             (*(int *)((int)needle + (iVar8 - iVar2) + -4) ==
              *(int *)((int)(lVar6 + 4) - (uVar12 & 0xc)))) {
            uVar7 = uVar10;
            goto LAB_00034294;
          }
          uVar14 = uVar14 - 1;
          uVar10 = uVar10 + 1;
          lVar15 = lVar15 + 4;
          lVar6 = lVar6 + 4;
        } while ((uVar14 & 0xffffffff) != 0);
      }
      else {
        uVar10 = 0;
        do {
          if ((uVar10 & 0xffffffff) == uVar7) goto LAB_00034294;
          lVar13 = uVar4 + (uVar10 & 0x3fffffff) * 4;
          lVar3 = lVar13 + -4;
          lVar15 = uVar5 - 4;
          uVar11 = (lVar6 - 1U & 0xffffffff) >> 2;
          do {
            lVar15 = lVar15 + 4;
            lVar3 = lVar3 + 4;
            if (*(int *)lVar3 != *(int *)lVar15) goto LAB_000342d4;
            uVar11 = uVar11 - 1;
          } while (uVar11 != 0);
          if (*(int *)((int)lVar13 + iVar8 + -4) == *(int *)((int)needle + iVar8 + -4)) {
            uVar7 = uVar10;
            goto LAB_00034294;
          }
LAB_000342d4:
          uVar10 = uVar10 + 1;
        } while ((uVar10 & 0xffffffff) != (uVar14 & 0xffffffff));
      }
    }
    else {
      uVar12 = -iVar8 - 5;
      lVar6 = (uVar10 & 0x3fffffff) * 4;
                    /* Unresolved local var: usize i@[???] */
      piVar9 = &iStack_41c;
      lVar15 = 0x100;
      do {
        piVar9 = piVar9 + 1;
        iVar8 = (int)lVar6;
        *piVar9 = iVar8;
        lVar15 = lVar15 + -1;
      } while (lVar15 != 0);
      uVar11 = lVar6 - 1;
      lVar6 = uVar5 - 1;
      uVar7 = uVar11;
      do {
        lVar6 = lVar6 + 1;
        local_418[*(byte *)lVar6] = uVar12;
        uVar12 = uVar12 - 1;
        uVar7 = uVar7 - 1;
      } while (uVar7 != 0);
      uVar7 = 0;
      do {
        if ((uVar7 & 3) == 0) {
          if ((uVar4 + uVar7 & 0xffffffff) != ZEXT48(needle)) {
            lVar15 = (uVar4 - 4) + uVar7;
            lVar6 = uVar5 - 4;
            uVar16 = (uVar11 & 0xffffffff) >> 2;
            do {
              lVar6 = lVar6 + 4;
              lVar15 = lVar15 + 4;
              if (*(int *)lVar15 != *(int *)lVar6) goto LAB_00034164;
              uVar16 = uVar16 - 1;
            } while (uVar16 != 0);
            if (*(int *)((int)(uVar4 + uVar7) + iVar8 + -4) != *(int *)((int)needle + iVar8 + -4))
            goto LAB_00034164;
          }
          uVar7 = (uVar7 & 0xffffffff) >> 2;
          goto LAB_00034294;
        }
LAB_00034164:
        uVar7 = local_418[*(byte *)((int)haystack + (int)uVar7 + iVar8 + -1)] + uVar7;
      } while ((uVar7 & 0xffffffff) <= (uVar14 - uVar10 & 0x3fffffff) << 2);
    }
  }
  return (____0_i32)0x0;
}

