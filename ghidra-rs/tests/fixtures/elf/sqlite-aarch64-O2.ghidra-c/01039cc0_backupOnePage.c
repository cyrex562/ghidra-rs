
/* WARNING: Removing unreachable block (ram,0x01039d94) */
/* WARNING: Removing unreachable block (ram,0x01039d1c) */

int backupOnePage(long param_1,ulong param_2,long param_3,int param_4)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  undefined4 uVar5;
  int iVar6;
  undefined8 uVar7;
  long *plVar8;
  long lVar9;
  code *pcVar10;
  undefined8 uVar11;
  long lVar12;
  long lVar13;
  long lVar14;
  long lVar15;
  long lVar16;
  long lVar17;
  long lVar18;
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  long local_68;
  
  plVar8 = *(long **)(*(long *)(param_1 + 8) + 8);
  iVar3 = *(int *)(*(long *)(*(long *)(param_1 + 0x28) + 8) + 0x34);
  lVar15 = (long)iVar3;
  iVar6 = *(int *)((long)plVar8 + 0x34);
  lVar16 = (long)iVar6;
  lVar14 = *plVar8;
  iVar1 = iVar3;
  if (iVar6 <= iVar3) {
    iVar1 = iVar6;
  }
  if (iVar3 != iVar6) {
    if (*(char *)(lVar14 + 0x10) != '\0') {
      return 8;
    }
    iVar6 = 0;
    if (*(char *)(lVar14 + 0x14) != '\0') {
      iVar6 = 8;
    }
    if (iVar6 != 0) {
      return iVar6;
    }
  }
  iVar6 = 0;
  if (0 < iVar3) {
    lVar17 = lVar15 * (param_2 & 0xffffffff);
    lVar18 = lVar17 - lVar15;
    do {
      lVar13 = 0;
      if (lVar16 != 0) {
        lVar13 = lVar18 / lVar16;
      }
      local_68 = 0;
      uVar2 = *(uint *)(*(long *)(*(long *)(param_1 + 8) + 8) + 0x34);
      uVar4 = 0;
      if (uVar2 != 0) {
        uVar4 = sqlite3PendingByte / uVar2;
      }
      if (uVar4 == (uint)lVar13) {
        iVar6 = 0;
      }
      else {
        iVar6 = (**(code **)(lVar14 + 0x108))(lVar14,(uint)lVar13 + 1,&local_68,0);
        if (iVar6 == 0) {
          lVar9 = *(long *)(local_68 + 0x28);
          if (((*(ushort *)(local_68 + 0x34) >> 2 & 1) == 0) ||
             (*(uint *)(lVar9 + 0x20) < *(uint *)(local_68 + 0x30))) {
            iVar6 = *(int *)(lVar9 + 0x30);
            if (iVar6 == 0) {
              if (*(uint *)(lVar9 + 0xc0) < *(uint *)(lVar9 + 0xb8)) {
                iVar6 = pagerWriteLargeSector();
              }
              else {
                iVar6 = pager_write();
              }
              goto joined_r0x01039e20;
            }
          }
          else {
            if (*(int *)(lVar9 + 0x80) != 0) {
              iVar6 = subjournalPageIfRequired();
joined_r0x01039e20:
              if (iVar6 != 0) goto LAB_01039e90;
            }
            lVar9 = 0;
            if (lVar15 != 0) {
              lVar9 = lVar18 / lVar15;
            }
            lVar13 = *(long *)(local_68 + 8) - lVar16 * lVar13;
            memcpyFast((____u8)(lVar13 + lVar18),(____const_u8)(param_3 + (lVar18 - lVar9 * lVar15))
                       ,(long)iVar1);
            iVar6 = 0;
            **(undefined1 **)(local_68 + 0x10) = 0;
            if ((param_4 == 0) && (lVar18 == 0)) {
              auVar20._8_8_ = 0xfffffff8;
              auVar20._0_8_ = 0xfffffff0ffffffe8;
              iVar6 = 0;
              uVar5 = *(undefined4 *)(*(long *)(*(long *)(param_1 + 0x28) + 8) + 0x40);
              auVar19._4_4_ = uVar5;
              auVar19._0_4_ = uVar5;
              auVar19._8_4_ = uVar5;
              auVar19._12_4_ = uVar5;
              auVar20 = NEON_ushl(auVar19,auVar20,4);
              *(uint *)(lVar13 + 0x1c) =
                   CONCAT13(auVar20[0xc],CONCAT12(auVar20[8],CONCAT11(auVar20[4],auVar20[0])));
            }
          }
        }
LAB_01039e90:
        if (local_68 != 0) {
          if ((*(ushort *)(local_68 + 0x34) >> 5 & 1) != 0) {
            lVar13 = *(long *)(local_68 + 0x28);
            iVar3 = *(int *)(local_68 + 0x30);
            uVar7 = *(undefined8 *)(local_68 + 8);
            lVar9 = *(long *)(lVar13 + 0xc0);
            plVar8 = *(long **)(lVar13 + 0x48);
            lVar12 = *plVar8;
            uVar11 = *(undefined8 *)(lVar13 + 0xa8);
            *(int *)(lVar13 + 0x98) = *(int *)(lVar13 + 0x98) + -1;
            pcVar10 = *(code **)(lVar12 + 0x90);
            *(long *)(lVar13 + 0xa8) = local_68;
            *(undefined8 *)(local_68 + 0x20) = uVar11;
            (*pcVar10)(plVar8,lVar9 * (ulong)(iVar3 - 1),uVar7);
            if (iVar6 != 0) {
              return iVar6;
            }
            goto LAB_01039ea8;
          }
          sqlite3PcacheRelease();
        }
        if (iVar6 != 0) {
          return iVar6;
        }
      }
LAB_01039ea8:
      lVar18 = lVar18 + lVar16;
    } while (lVar18 < lVar17);
  }
  return iVar6;
}

