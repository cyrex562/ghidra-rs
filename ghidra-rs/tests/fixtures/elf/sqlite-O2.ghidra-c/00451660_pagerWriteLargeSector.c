
int pagerWriteLargeSector(long param_1)

{
  long lVar1;
  int iVar2;
  int iVar3;
  long lVar4;
  byte bVar5;
  undefined8 extraout_RDX;
  undefined8 extraout_RDX_00;
  undefined8 extraout_RDX_01;
  undefined8 uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  long in_FS_OFFSET;
  bool bVar11;
  undefined1 auVar12 [16];
  long local_48;
  long local_40;
  
  lVar1 = *(long *)(param_1 + 0x28);
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  bVar5 = *(byte *)(lVar1 + 0x19) | 4;
  *(byte *)(lVar1 + 0x19) = bVar5;
  uVar9 = *(uint *)(param_1 + 0x30);
  iVar3 = (int)((long)(ulong)*(uint *)(lVar1 + 0xb8) / *(long *)(lVar1 + 0xc0));
  uVar7 = uVar9 - 1 & -iVar3;
  uVar8 = *(uint *)(lVar1 + 0x20);
  if (uVar8 < uVar9) {
    iVar2 = uVar9 - uVar7;
  }
  else {
    iVar2 = uVar8 - uVar7;
    if (uVar7 + iVar3 <= uVar8) {
      iVar2 = iVar3;
    }
  }
  if (iVar2 < 1) {
    iVar3 = 0;
  }
  else {
    uVar7 = uVar7 + 1;
    bVar5 = 0;
    iVar10 = 0;
    uVar8 = uVar7;
    if (uVar7 == uVar9) goto LAB_00451752;
LAB_004516e0:
    if (*(long *)(lVar1 + 0x40) == 0) goto LAB_00451752;
    iVar3 = sqlite3BitvecTestNotNull(*(long *)(lVar1 + 0x40),uVar8);
    if (iVar3 == 0) goto LAB_00451752;
    auVar12 = sqlite3PagerLookup(lVar1,uVar8);
    local_48 = auVar12._0_8_;
    if (local_48 == 0) goto LAB_004517b8;
    iVar3 = 0;
    bVar5 = bVar5 | *(byte *)(local_48 + 0x34) >> 3 & 1;
    sqlite3PagerUnrefNotNull(local_48);
    auVar12._8_8_ = extraout_RDX;
    auVar12._0_8_ = local_48;
    bVar11 = true;
LAB_00451730:
    local_48 = auVar12._0_8_;
    iVar10 = iVar10 + 1;
    if ((iVar10 < iVar2) && (bVar11)) {
      uVar8 = uVar8 + 1;
      if (uVar8 == *(uint *)(param_1 + 0x30)) {
LAB_00451752:
        auVar12._8_8_ = (long)sqlite3PendingByte % *(long *)(lVar1 + 0xc0);
        auVar12._0_8_ = local_48;
        if ((int)((long)sqlite3PendingByte / *(long *)(lVar1 + 0xc0)) + 1U == uVar8) {
LAB_004517b8:
          bVar11 = true;
          iVar3 = 0;
        }
        else {
          iVar3 = (**(code **)(lVar1 + 0x108))(lVar1,uVar8,&local_48,0);
          if (iVar3 != 0) goto LAB_00451783;
          iVar3 = pager_write(local_48);
          bVar5 = bVar5 | *(byte *)(local_48 + 0x34) >> 3 & 1;
          sqlite3PagerUnrefNotNull();
          auVar12._8_8_ = extraout_RDX_00;
          auVar12._0_8_ = local_48;
          bVar11 = iVar3 == 0;
        }
        goto LAB_00451730;
      }
      goto LAB_004516e0;
    }
    if ((bVar5 != 0) && (bVar11)) {
      uVar9 = iVar2 + uVar7;
      do {
        local_48 = auVar12._0_8_;
        auVar12 = sqlite3PagerLookup(lVar1,uVar7,auVar12._8_8_);
        uVar6 = auVar12._8_8_;
        lVar4 = auVar12._0_8_;
        if (lVar4 != 0) {
          *(ushort *)(lVar4 + 0x34) = *(ushort *)(lVar4 + 0x34) | 8;
          sqlite3PagerUnrefNotNull(lVar4);
          uVar6 = extraout_RDX_01;
        }
        auVar12._8_8_ = uVar6;
        auVar12._0_8_ = local_48;
        uVar7 = uVar7 + 1;
      } while (uVar7 != uVar9);
    }
LAB_00451783:
    bVar5 = *(byte *)(lVar1 + 0x19);
  }
  *(byte *)(lVar1 + 0x19) = bVar5 & 0xfb;
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar3;
}

