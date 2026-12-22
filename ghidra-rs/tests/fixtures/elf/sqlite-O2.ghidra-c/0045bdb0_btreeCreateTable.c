
ulong btreeCreateTable(undefined8 *param_1,uint *param_2,uint param_3)

{
  long lVar1;
  long lVar2;
  bool bVar3;
  ulong uVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  long lVar8;
  long in_FS_OFFSET;
  char local_61;
  uint local_60;
  uint local_5c;
  uint local_58;
  undefined4 local_54;
  long local_50;
  long local_48;
  long local_40;
  
  lVar1 = param_1[1];
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (*(char *)(lVar1 + 0x21) == '\0') {
    uVar4 = allocateBtreePage(lVar1,&local_50,&local_60,1,0);
    if ((int)uVar4 != 0) goto LAB_0045bf10;
    lVar8 = local_50;
  }
  else {
    for (lVar8 = *(long *)(lVar1 + 0x10); lVar8 != 0; lVar8 = *(long *)(lVar8 + 0x28)) {
      *(byte *)(lVar8 + 1) = *(byte *)(lVar8 + 1) & 0xfb;
    }
    *(undefined8 *)(lVar1 + 8) = *param_1;
    uVar6 = *(uint *)(*(long *)(*(long *)(lVar1 + 0x18) + 0x50) + 0x34);
    uVar6 = uVar6 >> 0x18 | (uVar6 & 0xff0000) >> 8 | (uVar6 & 0xff00) << 8 | uVar6 << 0x18;
    if (*(uint *)(lVar1 + 0x40) < uVar6) {
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x12501,
                  "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
      uVar4 = 0xb;
      goto LAB_0045bf10;
    }
    local_60 = uVar6 + 1;
    bVar3 = false;
    uVar6 = local_60;
    while( true ) {
      uVar5 = 0;
      if (1 < uVar6) {
        iVar7 = (uVar6 - 2) - (uVar6 - 2) % (*(uint *)(lVar1 + 0x38) / 5 + 1);
        uVar5 = iVar7 + 2;
        if (uVar5 == sqlite3PendingByte / *(uint *)(lVar1 + 0x34) + 1) {
          uVar5 = iVar7 + 3;
        }
      }
      if ((uVar6 != uVar5) && (sqlite3PendingByte / *(uint *)(lVar1 + 0x34) + 1 != uVar6)) break;
      uVar6 = uVar6 + 1;
      bVar3 = true;
    }
    if (bVar3) {
      local_60 = uVar6;
    }
    uVar4 = allocateBtreePage(lVar1,&local_48,&local_58,uVar6,1);
    local_5c = (uint)uVar4;
    if (local_5c != 0) goto LAB_0045bf10;
    lVar8 = local_48;
    if (local_58 != uVar6) {
      local_61 = '\0';
      local_54 = 0;
      if (*(long *)(lVar1 + 0x10) == 0) {
        if (local_48 != 0) {
          sqlite3PagerUnrefNotNull(*(undefined8 *)(local_48 + 0x70));
        }
      }
      else {
        uVar4 = saveCursorsOnList(*(long *)(lVar1 + 0x10),0,0);
        if (local_48 != 0) {
          sqlite3PagerUnrefNotNull(*(undefined8 *)(local_48 + 0x70));
          uVar4 = uVar4 & 0xffffffff;
        }
        if ((int)uVar4 != 0) goto LAB_0045bf10;
      }
      uVar4 = btreeGetPage(lVar1,uVar6,&local_50,0);
      if ((int)uVar4 != 0) goto LAB_0045bf10;
      uVar4 = ptrmapGet(lVar1,uVar6,&local_61,&local_54);
      lVar8 = local_50;
      if ((byte)(local_61 - 1U) < 2) {
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x12531,
                    "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
        uVar4 = 0xb;
      }
      else if ((int)uVar4 == 0) {
        uVar4 = relocatePage(lVar1,local_50,local_61,local_54,local_58,0);
        if (lVar8 != 0) {
          releasePage_part_0_isra_0(*(undefined8 *)(lVar8 + 0x70));
          uVar4 = uVar4 & 0xffffffff;
        }
        if (((int)uVar4 != 0) || (uVar4 = btreeGetPage(lVar1,uVar6,&local_50,0), (int)uVar4 != 0))
        goto LAB_0045bf10;
        uVar4 = sqlite3PagerWrite(*(undefined8 *)(local_50 + 0x70));
        local_5c = (uint)uVar4;
        lVar8 = local_50;
        if (local_5c == 0) goto LAB_0045becb;
        goto LAB_0045c089;
      }
      if (local_50 != 0) {
        releasePage_part_0_isra_0(*(undefined8 *)(local_50 + 0x70));
        uVar4 = uVar4 & 0xffffffff;
      }
      goto LAB_0045bf10;
    }
LAB_0045becb:
    ptrmapPut(lVar1,uVar6,1,0,&local_5c);
    uVar5 = local_5c;
    uVar4 = (ulong)local_5c;
    if (local_5c != 0) {
      if (lVar8 != 0) {
        sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar8 + 0x70));
        uVar4 = (ulong)uVar5;
      }
      goto LAB_0045bf10;
    }
    lVar1 = param_1[1];
    *(undefined8 *)(lVar1 + 8) = *param_1;
    lVar1 = *(long *)(lVar1 + 0x18);
    lVar2 = *(long *)(lVar1 + 0x50);
    uVar4 = sqlite3PagerWrite(*(undefined8 *)(lVar1 + 0x70));
    if ((int)uVar4 != 0) {
      local_50 = lVar8;
      if (lVar8 == 0) goto LAB_0045bf10;
LAB_0045c089:
      releasePage_part_0_isra_0(*(undefined8 *)(local_50 + 0x70));
      uVar4 = uVar4 & 0xffffffff;
      goto LAB_0045bf10;
    }
    *(uint *)(lVar2 + 0x34) =
         uVar6 >> 0x18 | (uVar6 & 0xff0000) >> 8 | (uVar6 & 0xff00) << 8 | uVar6 << 0x18;
  }
  zeroPage(lVar8,(-(uint)((param_3 & 1) == 0) & 0xfffffffd) + 0xd);
  if (*(long *)(lVar8 + 0x70) != 0) {
    sqlite3PagerUnrefNotNull();
  }
  *param_2 = local_60;
  uVar4 = 0;
LAB_0045bf10:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar4;
}

