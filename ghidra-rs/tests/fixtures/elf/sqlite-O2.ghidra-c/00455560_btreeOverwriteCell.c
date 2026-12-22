
int btreeOverwriteCell(long param_1,long param_2)

{
  int iVar1;
  char *pcVar2;
  long lVar3;
  int iVar4;
  int iVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  ulong uVar9;
  long in_FS_OFFSET;
  char *local_48;
  long local_40;
  
  iVar7 = *(int *)(param_2 + 0x28);
  pcVar2 = *(char **)(param_1 + 0x88);
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  iVar1 = *(int *)(param_2 + 0x24);
  uVar9 = *(ulong *)(param_1 + 0x38);
  local_48 = pcVar2;
  if ((*(ulong *)(pcVar2 + 0x58) < *(ushort *)(param_1 + 0x44) + uVar9) ||
     (uVar9 < (ulong)*(ushort *)(pcVar2 + 0x12) + *(long *)(pcVar2 + 0x50))) {
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x12240,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
LAB_004556d8:
    iVar5 = 0xb;
  }
  else {
    iVar4 = btreeOverwriteContent(pcVar2,uVar9,param_2,0,(ulong)*(ushort *)(param_1 + 0x44));
    iVar5 = iVar4;
    if (iVar4 == 0) {
      uVar9 = (ulong)*(ushort *)(param_1 + 0x44);
      uVar6 = iVar1 + iVar7;
      if (*(ushort *)(param_1 + 0x44) != uVar6) {
        lVar3 = *(long *)(pcVar2 + 0x48);
        uVar8 = *(uint *)(*(long *)(param_1 + 0x38) + uVar9);
        iVar7 = *(int *)(lVar3 + 0x38) + -4;
        uVar8 = uVar8 >> 0x18 | (uVar8 & 0xff0000) >> 8 | (uVar8 & 0xff00) << 8 | uVar8 << 0x18;
        do {
          iVar5 = btreeGetPage(lVar3,uVar8,&local_48,0);
          pcVar2 = local_48;
          if (iVar5 != 0) break;
          if ((*(short *)(*(long *)(local_48 + 0x70) + 0x36) != 1) || (*local_48 != '\0')) {
            sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x12253,
                        "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
            if (*(long *)(pcVar2 + 0x70) != 0) {
              sqlite3PagerUnrefNotNull();
            }
            goto LAB_004556d8;
          }
          iVar1 = (int)uVar9;
          if ((uint)(iVar1 + iVar7) < uVar6) {
            uVar8 = **(uint **)(local_48 + 0x50);
            uVar8 = uVar8 >> 0x18 | (uVar8 & 0xff0000) >> 8 | (uVar8 & 0xff00) << 8 | uVar8 << 0x18;
          }
          else {
            iVar7 = uVar6 - iVar1;
          }
          iVar5 = btreeOverwriteContent
                            (local_48,*(uint **)(local_48 + 0x50) + 1,param_2,uVar9,iVar7);
          if (*(long *)(pcVar2 + 0x70) != 0) {
            sqlite3PagerUnrefNotNull();
          }
          if (iVar5 != 0) break;
          uVar9 = (ulong)(uint)(iVar1 + iVar7);
          iVar5 = iVar4;
        } while (iVar1 + iVar7 < (int)uVar6);
      }
    }
  }
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar5;
}

