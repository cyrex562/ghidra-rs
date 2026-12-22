
uint pagerAddPageToRollbackJournal(long param_1)

{
  byte *pbVar1;
  long lVar2;
  long *plVar3;
  uint uVar4;
  uint uVar5;
  ulong uVar6;
  long lVar7;
  uint uVar8;
  uint uVar9;
  long lVar10;
  int iVar11;
  long in_FS_OFFSET;
  uint local_44;
  long local_40;
  
  lVar2 = *(long *)(param_1 + 0x28);
  lVar10 = *(long *)(param_1 + 8);
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar7 = *(long *)(lVar2 + 0x60);
  uVar9 = *(uint *)(lVar2 + 0x38);
  uVar4 = *(int *)(lVar2 + 0xc0) - 200;
  uVar6 = (ulong)uVar4;
  while (0 < (int)uVar4) {
    pbVar1 = (byte *)(lVar10 + uVar6);
    uVar6 = uVar6 - 200;
    uVar9 = uVar9 + *pbVar1;
    uVar4 = (uint)uVar6;
  }
  plVar3 = *(long **)(lVar2 + 0x50);
  uVar4 = *(uint *)(param_1 + 0x30);
  *(ushort *)(param_1 + 0x34) = *(ushort *)(param_1 + 0x34) | 8;
  local_44 = uVar4 >> 0x18 | (uVar4 & 0xff0000) >> 8 | (uVar4 & 0xff00) << 8 | uVar4 << 0x18;
  uVar4 = (**(code **)(*plVar3 + 0x18))(plVar3,&local_44,4,lVar7);
  if ((uVar4 == 0) &&
     (uVar4 = (**(code **)(**(long **)(lVar2 + 0x50) + 0x18))
                        (*(long **)(lVar2 + 0x50),lVar10,*(undefined4 *)(lVar2 + 0xc0),lVar7 + 4),
     uVar4 == 0)) {
    local_44 = uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 | uVar9 << 0x18;
    uVar4 = (**(code **)(**(long **)(lVar2 + 0x50) + 0x18))
                      (*(long **)(lVar2 + 0x50),&local_44,4,lVar7 + *(long *)(lVar2 + 0xc0) + 4);
    if (uVar4 == 0) {
      *(int *)(lVar2 + 0x34) = *(int *)(lVar2 + 0x34) + 1;
      *(long *)(lVar2 + 0x60) = *(long *)(lVar2 + 0x60) + *(long *)(lVar2 + 0xc0) + 8;
      uVar4 = sqlite3BitvecSet(*(undefined8 *)(lVar2 + 0x40),*(undefined4 *)(param_1 + 0x30));
      if (0 < *(int *)(lVar2 + 0x80)) {
        uVar9 = *(uint *)(param_1 + 0x30);
        iVar11 = 0;
        lVar10 = 0;
        uVar8 = 0;
        do {
          lVar7 = *(long *)(lVar2 + 0x78) + lVar10;
          if (uVar9 <= *(uint *)(lVar7 + 0x18)) {
            uVar5 = sqlite3BitvecSet(*(undefined8 *)(lVar7 + 0x10),uVar9);
            uVar8 = uVar8 | uVar5;
          }
          iVar11 = iVar11 + 1;
          lVar10 = lVar10 + 0x38;
        } while (iVar11 < *(int *)(lVar2 + 0x80));
        uVar4 = uVar8 | uVar4;
      }
    }
  }
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar4;
}

