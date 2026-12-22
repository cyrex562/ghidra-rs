
ulong btreeDropTable(undefined8 *param_1,ulong param_2,uint *param_3)

{
  long lVar1;
  long lVar2;
  long lVar3;
  uint uVar4;
  uint uVar5;
  ulong uVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  long in_FS_OFFSET;
  long local_50;
  long local_48;
  long local_40;
  
  lVar1 = param_1[1];
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_50 = 0;
  if (*(uint *)(lVar1 + 0x40) < (uint)param_2) {
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x125fa,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    uVar6 = 0xb;
  }
  else {
    uVar6 = sqlite3BtreeClearTable(param_1,param_2,0);
    if ((int)uVar6 == 0) {
      uVar6 = btreeGetPage(lVar1,param_2 & 0xffffffff,&local_50,0);
      lVar3 = local_50;
      if ((int)uVar6 == 0) {
        *param_3 = 0;
        if (*(char *)(lVar1 + 0x21) == '\0') {
          uVar4 = freePage2(*(undefined8 *)(local_50 + 0x48),local_50,*(undefined4 *)(local_50 + 4))
          ;
          sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar3 + 0x70));
          uVar6 = (ulong)uVar4;
        }
        else {
          lVar2 = param_1[1];
          *(undefined8 *)(lVar2 + 8) = *param_1;
          uVar4 = *(uint *)(*(long *)(*(long *)(lVar2 + 0x18) + 0x50) + 0x34);
          uVar4 = uVar4 >> 0x18 | (uVar4 & 0xff0000) >> 8 | (uVar4 & 0xff00) << 8 | uVar4 << 0x18;
          if ((uint)param_2 == uVar4) {
            uVar5 = freePage2(*(undefined8 *)(local_50 + 0x48),local_50,
                              *(undefined4 *)(local_50 + 4));
            sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar3 + 0x70));
            uVar6 = (ulong)uVar5;
            if (uVar5 != 0) goto LAB_0045c1c7;
          }
          else {
            if (local_50 != 0) {
              sqlite3PagerUnrefNotNull(*(undefined8 *)(local_50 + 0x70));
            }
            uVar6 = btreeGetPage(lVar1,uVar4,&local_48,0);
            lVar3 = local_48;
            if ((int)uVar6 != 0) goto LAB_0045c1c7;
            uVar6 = relocatePage(lVar1,local_48,1,0,param_2 & 0xffffffff,0);
            if (lVar3 != 0) {
              sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar3 + 0x70));
              uVar6 = uVar6 & 0xffffffff;
            }
            if ((int)uVar6 != 0) goto LAB_0045c1c7;
            local_48 = 0;
            uVar6 = btreeGetPage(lVar1,uVar4,&local_48,0);
            lVar3 = local_48;
            if ((int)uVar6 != 0) {
              if (local_48 != 0) {
                sqlite3PagerUnrefNotNull(*(undefined8 *)(local_48 + 0x70));
                uVar6 = uVar6 & 0xffffffff;
              }
              goto LAB_0045c1c7;
            }
            uVar5 = freePage2(*(undefined8 *)(local_48 + 0x48),local_48,
                              *(undefined4 *)(local_48 + 4));
            sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar3 + 0x70));
            uVar6 = (ulong)uVar5;
            if (uVar5 != 0) goto LAB_0045c1c7;
            *param_3 = uVar4;
          }
          uVar5 = sqlite3PendingByte / *(uint *)(lVar1 + 0x34) + 1;
          do {
            do {
              uVar7 = uVar4;
              uVar4 = uVar7 - 1;
            } while (uVar5 == uVar4);
            uVar9 = 0;
            if (1 < uVar4) {
              uVar7 = uVar7 - 3;
              iVar8 = uVar7 - uVar7 % (*(uint *)(lVar1 + 0x38) / 5 + 1);
              uVar9 = iVar8 + 2;
              if (uVar5 == uVar9) {
                uVar9 = iVar8 + 3;
              }
            }
          } while (uVar4 == uVar9);
          lVar1 = param_1[1];
          *(undefined8 *)(lVar1 + 8) = *param_1;
          lVar1 = *(long *)(lVar1 + 0x18);
          lVar3 = *(long *)(lVar1 + 0x50);
          uVar6 = sqlite3PagerWrite(*(undefined8 *)(lVar1 + 0x70));
          if ((int)uVar6 == 0) {
            *(uint *)(lVar3 + 0x34) =
                 uVar4 >> 0x18 | (uVar4 & 0xff0000) >> 8 | (uVar4 & 0xff00) << 8 | uVar4 * 0x1000000
            ;
          }
        }
      }
      else if (local_50 != 0) {
        sqlite3PagerUnrefNotNull(*(undefined8 *)(local_50 + 0x70));
        uVar6 = uVar6 & 0xffffffff;
      }
    }
  }
LAB_0045c1c7:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar6;
}

