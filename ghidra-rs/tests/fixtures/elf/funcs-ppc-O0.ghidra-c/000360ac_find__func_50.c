
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void find__func_50(void)

{
  int iVar1;
  int iVar2;
  int iVar3;
  uint *in__r3;
  longlong in_r4;
  longlong lVar4;
  uint uVar5;
  ulonglong in_r5;
  ulonglong in_r6;
  int *piVar6;
  ulonglong in_r7;
  int iVar7;
  int iVar9;
  ulonglong uVar8;
  uint uVar11;
  ulonglong uVar10;
  int *piVar12;
  uint uVar13;
  longlong lVar14;
  longlong lVar15;
  longlong lVar16;
  ulonglong uVar17;
  int iStack_420;
  uint local_41c [263];
  
                    /* Unresolved local var: usize i@[???] */
  uVar11 = 0;
  if ((in_r5 & 0xffffffff) < (in_r7 & 0xffffffff)) {
    iVar9 = 0;
  }
  else {
    piVar6 = (int *)in_r6;
    if ((in_r7 & 0xffffffff) < 2) {
      iVar9 = 1;
      if ((in_r7 & 0xffffffff) != 0) {
                    /* Unresolved local var: u8 c@[???]
                       Unresolved local var: usize j@[???] */
        lVar4 = in_r4 + -1;
        uVar11 = 0;
        do {
          lVar4 = lVar4 + 1;
          if (*(char *)lVar4 == *(char *)piVar6) goto LAB_000360e0;
          uVar11 = uVar11 + 1;
          in_r5 = in_r5 - 1;
        } while (in_r5 != 0);
        iVar9 = 0;
        uVar11 = 0;
      }
    }
    else {
      iVar7 = (int)in_r7;
      if (((in_r5 & 0xffffffff) < 0x34) || ((in_r7 & 0xffffffff) < 5)) {
        if ((in_r7 & 0xffffffff) < 0x11) {
                    /* Unresolved local var: usize end@[???]
                       Unresolved local var: usize i@[???] */
          uVar13 = (int)piVar6 - (int)in_r4;
          uVar10 = (in_r5 - in_r7) + 1;
          if ((in_r7 & 0xffffffff) < 4) {
            lVar14 = in_r4 + -1;
            lVar15 = (in_r6 - in_r4) + 1;
            lVar4 = in_r7 + in_r4 + -2;
            uVar5 = 0;
            do {
              uVar11 = uVar5;
              iVar9 = 1;
              lVar15 = lVar15 + -1;
              if (lVar15 == 0) goto LAB_00036498;
              iVar2 = (int)lVar14;
                    /* Unresolved local var: u32 x@[???] */
              lVar14 = lVar14 + 1;
              if (((*(char *)(iVar2 + 1) == *(char *)piVar6) &&
                  (*(char *)((int)lVar4 + 1) == *(char *)((int)piVar6 + iVar7 + -1))) &&
                 (*(char *)(iVar2 + 2) == *(char *)((int)piVar6 + 1))) break;
              uVar5 = uVar11 + 1;
              iVar9 = 0;
              uVar11 = 0;
              lVar4 = lVar4 + 1;
            } while ((uVar10 & 0xffffffff) != (ulonglong)uVar5);
          }
          else {
            uVar8 = (in_r7 & 0xffffffff) >> 1 & 0xc;
            iVar3 = (int)uVar8;
            iVar2 = iVar7 - iVar3;
            lVar16 = in_r4 + -1;
            lVar14 = (in_r6 - in_r4) + 1;
            uVar17 = 0;
            lVar4 = lVar16 + uVar8;
            lVar15 = in_r7 + in_r4 + -5;
            do {
              iVar9 = 1;
              lVar14 = lVar14 + -1;
              if (lVar14 == 0) goto LAB_00036498;
              iVar1 = (int)lVar16;
                    /* Unresolved local var: usize n@[???] */
              lVar16 = lVar16 + 1;
              if (((*piVar6 == *(int *)(iVar1 + 1)) &&
                  (*(int *)((int)piVar6 + iVar7 + -4) == *(int *)((int)lVar15 + 1))) &&
                 ((*(int *)((int)piVar6 + iVar3) == *(int *)((int)lVar4 + 1) &&
                  (uVar11 = (uint)uVar17,
                  *(int *)((int)piVar6 + iVar2 + -4) == *(int *)(iVar2 + (int)in_r4 + -4 + uVar11)))
                 )) break;
              uVar17 = uVar17 + 1;
              iVar9 = 0;
              uVar11 = 0;
              lVar4 = lVar4 + 1;
              lVar15 = lVar15 + 1;
            } while ((uVar10 & 0xffffffff) != (uVar17 & 0xffffffff));
          }
        }
        else {
          uVar10 = 0;
          do {
            iVar9 = 1;
            uVar13 = (uint)(in_r6 - in_r4);
            if ((uVar10 & 0xffffffff) == (in_r6 - in_r4 & 0xffffffff)) goto LAB_00036498;
            lVar15 = in_r4 + uVar10 + -4;
            lVar4 = in_r6 - 4;
            uVar17 = (in_r7 - 1 & 0xffffffff) >> 2;
            do {
              lVar4 = lVar4 + 4;
              lVar15 = lVar15 + 4;
              if (*(int *)lVar15 != *(int *)lVar4) goto LAB_00036300;
              uVar17 = uVar17 - 1;
            } while (uVar17 != 0);
            if (*(int *)((int)(in_r4 + uVar10) + iVar7 + -4) == *(int *)((int)piVar6 + iVar7 + -4))
            {
              uVar11 = (uint)uVar10;
              break;
            }
LAB_00036300:
            uVar10 = uVar10 + 1;
            iVar9 = 0;
            uVar11 = 0;
          } while ((uVar10 & 0xffffffff) != ((in_r5 - in_r7) + 1 & 0xffffffff));
        }
      }
      else {
                    /* Unresolved local var: usize i@[???] */
        piVar12 = &iStack_420;
        lVar4 = 0x100;
        do {
          piVar12 = piVar12 + 1;
          *piVar12 = iVar7;
          lVar4 = lVar4 + -1;
        } while (lVar4 != 0);
        uVar8 = in_r7 - 1;
        lVar4 = in_r6 - 1;
        uVar10 = uVar8;
        uVar17 = uVar8;
        do {
          lVar4 = lVar4 + 1;
          local_41c[*(byte *)lVar4] = (uint)uVar10;
          uVar10 = uVar10 - 1;
          uVar17 = uVar17 - 1;
        } while (uVar17 != 0);
        if ((in_r7 & 0xffffffff) < 0x11) {
          uVar13 = (uint)((in_r7 & 0xffffffff) >> 1) & 0xc;
          uVar10 = 0;
          do {
            uVar11 = (uint)uVar10;
            if ((in_r4 + uVar10 & 0xffffffff) == (in_r6 & 0xffffffff)) goto LAB_000363e0;
            piVar12 = (int *)(in_r4 + uVar10);
                    /* Unresolved local var: u32 x@[???]
                       Unresolved local var: usize n@[???] */
            uVar5 = *(uint *)((int)piVar12 + iVar7 + -4);
            if (((*piVar6 == *piVar12) && (*(uint *)((int)piVar6 + iVar7 + -4) == uVar5)) &&
               ((*(int *)((int)piVar6 + uVar13) == *(int *)((int)piVar12 + uVar13) &&
                (*(int *)((int)piVar6 + (iVar7 - uVar13) + -4) ==
                 *(int *)((int)piVar12 + (iVar7 - uVar13) + -4))))) goto LAB_000363e0;
            uVar11 = 0;
            uVar10 = local_41c[uVar5 & 0xff] + uVar10;
            iVar9 = 0;
          } while ((uVar10 & 0xffffffff) <= (in_r5 - in_r7 & 0xffffffff));
        }
        else {
          uVar10 = 0;
          do {
            uVar11 = (uint)uVar10;
            if ((in_r4 + uVar10 & 0xffffffff) == (in_r6 & 0xffffffff)) goto LAB_000363e0;
            lVar15 = in_r4 + -4 + uVar10;
            lVar4 = in_r6 - 4;
            uVar17 = (uVar8 & 0xffffffff) >> 2;
            do {
              lVar4 = lVar4 + 4;
              lVar15 = lVar15 + 4;
              iVar9 = (int)(in_r4 + uVar10);
              if (*(int *)lVar15 != *(int *)lVar4) {
                uVar13 = (uint)*(byte *)(iVar9 + iVar7 + -1);
                goto LAB_00036380;
              }
              uVar17 = uVar17 - 1;
            } while (uVar17 != 0);
            uVar13 = *(uint *)(iVar9 + iVar7 + -4);
            if (uVar13 == *(uint *)((int)piVar6 + iVar7 + -4)) goto LAB_000363e0;
LAB_00036380:
            uVar11 = 0;
            uVar10 = local_41c[uVar13 & 0xff] + uVar10;
            iVar9 = 0;
          } while ((uVar10 & 0xffffffff) <= (in_r5 - in_r7 & 0xffffffff));
        }
      }
    }
  }
LAB_000360e0:
  *in__r3 = uVar11;
  in__r3[1] = iVar9 << 0x18;
  return;
LAB_00036498:
  uVar11 = uVar13;
  iVar9 = 1;
  goto LAB_000360e0;
LAB_000363e0:
  iVar9 = 1;
  goto LAB_000360e0;
}

