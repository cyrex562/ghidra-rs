
int freePage2(long param_1,undefined1 *param_2,uint param_3)

{
  short *psVar1;
  int *piVar2;
  long lVar3;
  undefined8 uVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  uint *puVar8;
  uint uVar9;
  long lVar10;
  long in_FS_OFFSET;
  int local_54;
  long local_50;
  undefined1 *local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_50 = 0;
  if ((param_3 < 2) || (*(uint *)(param_1 + 0x40) < param_3)) {
    iVar5 = 0xb;
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x1191a,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    goto LAB_00457724;
  }
  lVar3 = *(long *)(param_1 + 0x18);
  if (param_2 == (undefined1 *)0x0) {
    param_2 = (undefined1 *)btreePageLookup();
    local_48 = param_2;
    local_54 = sqlite3PagerWrite(*(undefined8 *)(lVar3 + 0x70));
    iVar5 = local_54;
    if (local_54 == 0) {
      uVar9 = *(uint *)(*(long *)(lVar3 + 0x50) + 0x24);
      uVar6 = (uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 | uVar9 << 0x18) + 1;
      *(uint *)(*(long *)(lVar3 + 0x50) + 0x24) =
           uVar6 >> 0x18 | (uVar6 & 0xff0000) >> 8 | (uVar6 & 0xff00) << 8 | uVar6 * 0x1000000;
      if ((*(byte *)(param_1 + 0x28) & 4) == 0) {
        if (*(char *)(param_1 + 0x21) != '\0') goto LAB_00457a00;
LAB_00457a1f:
        lVar10 = 0;
        uVar6 = 0;
        if (uVar9 == 0) {
LAB_004577e7:
          if ((param_2 != (undefined1 *)0x0) ||
             (iVar5 = btreeGetPage(param_1,param_3,&local_48,0), param_2 = local_48, iVar5 == 0))
          goto LAB_00457815;
          goto LAB_004579a0;
        }
LAB_00457789:
        uVar9 = *(uint *)(*(long *)(lVar3 + 0x50) + 0x20);
        uVar6 = uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 | uVar9 << 0x18;
        if (*(uint *)(param_1 + 0x40) < uVar6) {
          sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11949,
                      "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
          iVar5 = 0xb;
          goto LAB_004579db;
        }
        iVar5 = btreeGetPage(param_1,uVar6,&local_50,0);
        lVar10 = local_50;
        if (iVar5 != 0) {
LAB_004579a0:
          if (param_2 != (undefined1 *)0x0) goto LAB_0045784c;
          goto LAB_00457860;
        }
        uVar9 = *(uint *)(*(long *)(local_50 + 0x50) + 4);
        uVar7 = *(uint *)(param_1 + 0x38) >> 2;
        uVar9 = uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 | uVar9 << 0x18;
        if (uVar7 - 2 < uVar9) {
          iVar5 = 0xb;
          sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11954,
                      "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
          goto LAB_004579a0;
        }
        if (uVar7 - 8 <= uVar9) goto LAB_004577e7;
        iVar5 = sqlite3PagerWrite(*(undefined8 *)(local_50 + 0x70));
        if (iVar5 == 0) {
          uVar6 = uVar9 + 1;
          *(uint *)(*(long *)(lVar10 + 0x50) + 4) =
               uVar6 >> 0x18 | (uVar6 & 0xff0000) >> 8 | (uVar6 & 0xff00) << 8 | uVar6 * 0x1000000;
          *(uint *)(*(long *)(lVar10 + 0x50) + (ulong)(uVar9 * 4 + 8)) =
               param_3 >> 0x18 | (param_3 & 0xff0000) >> 8 | (param_3 & 0xff00) << 8 |
               param_3 << 0x18;
          if ((param_2 != (undefined1 *)0x0) && ((*(byte *)(param_1 + 0x28) & 4) == 0)) {
            lVar3 = *(long *)(param_2 + 0x70);
            if ((*(char *)(*(long *)(lVar3 + 0x28) + 0x10) == '\0') &&
               (((*(ushort *)(lVar3 + 0x34) & 2) != 0 &&
                (*(int *)(*(long *)(lVar3 + 0x28) + 0x80) == 0)))) {
              *(ushort *)(lVar3 + 0x34) = *(ushort *)(lVar3 + 0x34) & 0xfffb | 0x10;
            }
          }
          puVar8 = *(uint **)(param_1 + 0x60);
          if (puVar8 == (uint *)0x0) {
            uVar9 = *(uint *)(param_1 + 0x40);
            puVar8 = (uint *)sqlite3MallocZero(0x200);
            if (puVar8 == (uint *)0x0) {
              iVar5 = 7;
              *(undefined8 *)(param_1 + 0x60) = 0;
              goto LAB_004579a0;
            }
            *puVar8 = uVar9;
            *(uint **)(param_1 + 0x60) = puVar8;
          }
          if (param_3 <= *puVar8) {
            iVar5 = sqlite3BitvecSet(puVar8,param_3);
          }
          goto LAB_004579a0;
        }
        if (param_2 != (undefined1 *)0x0) {
          *param_2 = 0;
          sqlite3PagerUnrefNotNull(*(undefined8 *)(param_2 + 0x70));
        }
        goto LAB_00457869;
      }
      if ((param_2 != (undefined1 *)0x0) ||
         (iVar5 = btreeGetPage(param_1,param_3,&local_48,0), param_2 = local_48, iVar5 == 0))
      goto LAB_0045791d;
    }
LAB_004579db:
    if (param_2 == (undefined1 *)0x0) goto LAB_00457724;
  }
  else {
    lVar10 = *(long *)(param_2 + 0x70);
    uVar4 = *(undefined8 *)(lVar3 + 0x70);
    psVar1 = (short *)(lVar10 + 0x36);
    *psVar1 = *psVar1 + 1;
    piVar2 = (int *)(*(long *)(lVar10 + 0x18) + 0x18);
    *piVar2 = *piVar2 + 1;
    local_48 = param_2;
    iVar5 = sqlite3PagerWrite(uVar4);
    local_54 = iVar5;
    if (iVar5 == 0) {
      uVar9 = *(uint *)(*(long *)(lVar3 + 0x50) + 0x24);
      uVar6 = (uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 | uVar9 << 0x18) + 1;
      *(uint *)(*(long *)(lVar3 + 0x50) + 0x24) =
           uVar6 >> 0x18 | (uVar6 & 0xff0000) >> 8 | (uVar6 & 0xff00) << 8 | uVar6 * 0x1000000;
      local_54 = 0;
      if ((*(byte *)(param_1 + 0x28) & 4) == 0) {
        local_54 = iVar5;
        if (*(char *)(param_1 + 0x21) != '\0') {
LAB_00457a00:
          ptrmapPut(param_1,param_3,2,0,&local_54);
          iVar5 = local_54;
          if (local_54 == 0) goto LAB_00457a1f;
          goto LAB_004579db;
        }
        lVar10 = 0;
        uVar6 = 0;
        if (uVar9 != 0) goto LAB_00457789;
      }
      else {
LAB_0045791d:
        local_54 = sqlite3PagerWrite(*(undefined8 *)(param_2 + 0x70));
        iVar5 = local_54;
        if ((local_54 != 0) ||
           ((memset(*(void **)(param_2 + 0x50),0,(ulong)*(uint *)(*(long *)(param_2 + 0x48) + 0x34))
            , *(char *)(param_1 + 0x21) != '\0' &&
            (ptrmapPut(param_1,param_3,2,0,&local_54), iVar5 = local_54, local_54 != 0))))
        goto LAB_00457718;
        if (uVar9 != 0) goto LAB_00457789;
        lVar10 = 0;
        uVar6 = 0;
      }
LAB_00457815:
      iVar5 = sqlite3PagerWrite(*(undefined8 *)(param_2 + 0x70));
      if (iVar5 == 0) {
        **(uint **)(param_2 + 0x50) =
             uVar6 >> 0x18 | (uVar6 & 0xff0000) >> 8 | (uVar6 & 0xff00) << 8 | uVar6 << 0x18;
        *(undefined4 *)(*(long *)(param_2 + 0x50) + 4) = 0;
        *(uint *)(*(long *)(lVar3 + 0x50) + 0x20) =
             param_3 >> 0x18 | (param_3 & 0xff0000) >> 8 | (param_3 & 0xff00) << 8 | param_3 << 0x18
        ;
      }
LAB_0045784c:
      *param_2 = 0;
      sqlite3PagerUnrefNotNull(*(undefined8 *)(param_2 + 0x70));
LAB_00457860:
      if (lVar10 == 0) goto LAB_00457724;
LAB_00457869:
      sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar10 + 0x70));
      goto LAB_00457724;
    }
  }
LAB_00457718:
  *param_2 = 0;
  sqlite3PagerUnrefNotNull(*(undefined8 *)(param_2 + 0x70));
LAB_00457724:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar5;
}

