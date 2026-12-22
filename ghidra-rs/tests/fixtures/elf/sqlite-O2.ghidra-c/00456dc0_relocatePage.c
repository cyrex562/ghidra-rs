
ulong relocatePage(long *param_1,long param_2,byte param_3,undefined4 param_4,uint param_5,
                  uint param_6)

{
  uint uVar1;
  uint uVar2;
  long lVar3;
  ushort uVar4;
  ushort uVar5;
  uint uVar6;
  int iVar7;
  long lVar8;
  ulong uVar9;
  undefined8 uVar10;
  long lVar11;
  uint *puVar12;
  long in_FS_OFFSET;
  undefined4 local_6c;
  uint local_64;
  char *local_60;
  long local_58 [2];
  uint local_48;
  ushort local_44;
  ushort local_42;
  long local_40;
  
  uVar1 = *(uint *)(param_2 + 4);
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (uVar1 < 3) {
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x10e9f,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
  }
  else {
    lVar11 = *(long *)(param_2 + 0x70);
    lVar3 = *param_1;
    if ((*(char *)(lVar3 + 0x10) != '\0') && (uVar9 = sqlite3PagerWrite(lVar11), (int)uVar9 != 0))
    goto LAB_00456f00;
    uVar4 = *(ushort *)(lVar11 + 0x34);
    if ((uVar4 & 2) == 0) {
      if ((uVar4 & 8) == 0) goto LAB_00456e33;
LAB_00456e29:
      if ((param_6 & 1) != 0) goto LAB_00456e33;
      uVar6 = *(uint *)(lVar11 + 0x30);
    }
    else {
      uVar9 = subjournalPageIfRequired(lVar11);
      if ((int)uVar9 != 0) goto LAB_00456f00;
      uVar4 = *(ushort *)(lVar11 + 0x34);
      if ((uVar4 & 8) != 0) goto LAB_00456e29;
LAB_00456e33:
      uVar6 = 0;
    }
    *(ushort *)(lVar11 + 0x34) = uVar4 & 0xfff7;
    lVar8 = sqlite3PagerLookup(lVar3,param_5);
    if (lVar8 == 0) {
      local_6c = *(undefined4 *)(lVar11 + 0x30);
      sqlite3PcacheMove(lVar11,param_5);
      uVar4 = *(ushort *)(lVar11 + 0x34);
      if ((uVar4 & 0x11) != 0) {
LAB_00456ea6:
        if ((uVar4 & 1) == 0) {
          *(ushort *)(lVar11 + 0x34) = uVar4 & 0xffef;
        }
        else {
          *(ushort *)(lVar11 + 0x34) = uVar4 & 0xffef ^ 3;
          pcacheManageDirtyList(lVar11,2);
        }
        goto LAB_00456eb9;
      }
    }
    else {
      if (1 < *(short *)(lVar8 + 0x36)) {
        sqlite3PagerUnrefNotNull(lVar8);
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0xe990,
                    "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
        goto LAB_00457104;
      }
      *(ushort *)(lVar11 + 0x34) = *(ushort *)(lVar11 + 0x34) | *(ushort *)(lVar8 + 0x34) & 8;
      if (*(char *)(lVar3 + 0x10) == '\0') {
        sqlite3PcacheDrop(lVar8);
      }
      else {
        sqlite3PcacheMove(lVar8,*(int *)(lVar3 + 0x20) + 1);
      }
      local_6c = *(undefined4 *)(lVar11 + 0x30);
      sqlite3PcacheMove(lVar11,param_5);
      uVar4 = *(ushort *)(lVar11 + 0x34);
      if ((uVar4 & 0x11) != 0) goto LAB_00456ea6;
LAB_00456eb9:
      if ((*(char *)(lVar3 + 0x10) != '\0') && (lVar8 != 0)) {
        sqlite3PcacheMove(lVar8,local_6c);
        sqlite3PagerUnrefNotNull(lVar8);
      }
    }
    if (uVar6 != 0) {
      uVar9 = (**(code **)(lVar3 + 0x108))(lVar3,uVar6,local_58,0);
      if ((int)uVar9 != 0) {
        if (uVar6 <= *(uint *)(lVar3 + 0x24)) {
          sqlite3BitvecClear(*(undefined8 *)(lVar3 + 0x40),uVar6,*(undefined8 *)(lVar3 + 0x110));
          uVar9 = uVar9 & 0xffffffff;
        }
        goto LAB_00456f00;
      }
      uVar4 = *(ushort *)(local_58[0] + 0x34);
      if ((uVar4 & 0x11) == 0) {
        uVar5 = uVar4 | 8;
LAB_00456f66:
        *(ushort *)(local_58[0] + 0x34) = uVar5;
      }
      else {
        uVar5 = uVar4 & 0xffef | 8;
        if ((uVar4 & 1) == 0) goto LAB_00456f66;
        *(ushort *)(local_58[0] + 0x34) = uVar5 ^ 3;
        pcacheManageDirtyList(local_58[0],2);
      }
      sqlite3PagerUnrefNotNull(local_58[0]);
    }
    local_64 = 0;
    *(uint *)(param_2 + 4) = param_5;
    if ((param_3 & 0xfb) == 1) {
      uVar9 = setChildPtrmaps(param_2);
      if (((int)uVar9 != 0) || (param_3 == 1)) goto LAB_00456f00;
    }
    else {
      uVar6 = **(uint **)(param_2 + 0x50);
      if (uVar6 != 0) {
        ptrmapPut(param_1,uVar6 >> 0x18 | (uVar6 & 0xff0000) >> 8 | (uVar6 & 0xff00) << 8 |
                          uVar6 << 0x18,4,param_5,&local_64);
        uVar9 = (ulong)local_64;
        if (local_64 != 0) goto LAB_00456f00;
      }
    }
    uVar9 = btreeGetPage(param_1,param_4,&local_60,0);
    if ((int)uVar9 != 0) goto LAB_00456f00;
    uVar6 = sqlite3PagerWrite(*(undefined8 *)(local_60 + 0x70));
    if (uVar6 != 0) {
      sqlite3PagerUnrefNotNull(*(undefined8 *)(local_60 + 0x70));
      uVar9 = (ulong)uVar6;
      goto LAB_00456f00;
    }
    if (param_3 == 4) {
      puVar12 = *(uint **)(local_60 + 0x50);
      uVar10 = 0x10e57;
      uVar6 = *puVar12;
      if (uVar1 == (uVar6 >> 0x18 | (uVar6 & 0xff0000) >> 8 | (uVar6 & 0xff00) << 8 | uVar6 << 0x18)
         ) {
LAB_00457299:
        *puVar12 = param_5 >> 0x18 | (param_5 & 0xff0000) >> 8 | (param_5 & 0xff00) << 8 |
                   param_5 << 0x18;
        local_64 = 0;
        sqlite3PagerUnrefNotNull(*(undefined8 *)(local_60 + 0x70));
LAB_004570a1:
        ptrmapPut(param_1,param_5,param_3,param_4,&local_64);
        uVar9 = (ulong)local_64;
        goto LAB_00456f00;
      }
    }
    else {
      if ((*local_60 == '\0') && (iVar7 = btreeInitPage(local_60), iVar7 != 0)) {
        sqlite3PagerUnrefNotNull(*(undefined8 *)(local_60 + 0x70));
        goto LAB_00457104;
      }
      uVar4 = *(ushort *)(local_60 + 0x18);
      lVar11 = 0;
      if (uVar4 != 0) {
        do {
          uVar5 = *(ushort *)(*(long *)(local_60 + 0x60) + lVar11 * 2);
          puVar12 = (uint *)((ulong)(*(ushort *)(local_60 + 0x1a) & (uVar5 << 8 | uVar5 >> 8)) +
                            *(long *)(local_60 + 0x50));
          uVar6 = (uint)lVar11;
          if (param_3 == 3) {
            (**(code **)(local_60 + 0x80))(local_60,puVar12,local_58);
            if (local_44 < local_48) {
              uVar9 = (ulong)local_42;
              if ((ulong)*(uint *)(*(long *)(local_60 + 0x48) + 0x38) + *(long *)(local_60 + 0x50) <
                  (long)puVar12 + uVar9) {
                uVar10 = 0x10e6a;
                goto LAB_00457316;
              }
              uVar2 = *(uint *)((long)puVar12 + (uVar9 - 4));
              if (uVar1 == (uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 |
                           uVar2 << 0x18)) {
                *(uint *)((long)puVar12 + (uVar9 - 4)) =
                     param_5 >> 0x18 | (param_5 & 0xff0000) >> 8 | (param_5 & 0xff00) << 8 |
                     param_5 << 0x18;
                goto LAB_00457090;
              }
            }
          }
          else {
            uVar2 = *puVar12;
            if (uVar1 == (uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 |
                         uVar2 << 0x18)) {
              *puVar12 = param_5 >> 0x18 | (param_5 & 0xff0000) >> 8 | (param_5 & 0xff00) << 8 |
                         param_5 << 0x18;
              goto LAB_004572e3;
            }
          }
          lVar11 = lVar11 + 1;
        } while ((int)lVar11 < (int)(uint)uVar4);
        uVar6 = uVar6 + 1;
LAB_004572e3:
        if (uVar4 == uVar6) goto LAB_004572ec;
LAB_00457090:
        local_64 = 0;
        sqlite3PagerUnrefNotNull(*(undefined8 *)(local_60 + 0x70));
        goto LAB_004570a1;
      }
LAB_004572ec:
      if (param_3 == 5) {
        puVar12 = (uint *)(*(long *)(local_60 + 0x50) + 8 + (ulong)(byte)local_60[9]);
        uVar6 = *puVar12;
        if (uVar1 == (uVar6 >> 0x18 | (uVar6 & 0xff0000) >> 8 | (uVar6 & 0xff00) << 8 |
                     uVar6 << 0x18)) goto LAB_00457299;
      }
      uVar10 = 0x10e7c;
    }
LAB_00457316:
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar10,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    sqlite3PagerUnrefNotNull(*(undefined8 *)(local_60 + 0x70));
  }
LAB_00457104:
  uVar9 = 0xb;
LAB_00456f00:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar9;
}

