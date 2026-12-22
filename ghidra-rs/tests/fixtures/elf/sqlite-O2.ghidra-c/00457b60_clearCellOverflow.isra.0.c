
int clearCellOverflow_isra_0
              (long param_1,ulong param_2,long param_3,int param_4,ushort param_5,ushort param_6)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  long lVar4;
  undefined8 uVar5;
  ulong extraout_RDX;
  ulong extraout_RDX_00;
  ulong uVar6;
  ulong extraout_RDX_01;
  ulong extraout_RDX_02;
  uint uVar7;
  long in_FS_OFFSET;
  uint local_4c;
  long local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_2 < param_3 + (ulong)param_6) {
    uVar5 = 0x119ad;
LAB_00457d0c:
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar5,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
LAB_00457c43:
    iVar3 = 0xb;
  }
  else {
    uVar7 = *(int *)(param_1 + 0x38) - 4;
    uVar1 = ((param_4 + -1) - (uint)param_5) + uVar7;
    uVar2 = uVar1 / uVar7;
    uVar6 = (ulong)uVar1 % (ulong)uVar7;
    if (uVar2 != 0) {
      uVar7 = *(uint *)(param_3 + -4 + (ulong)param_6);
      uVar7 = uVar7 >> 0x18 | (uVar7 & 0xff0000) >> 8 | (uVar7 & 0xff00) << 8 | uVar7 << 0x18;
      do {
        uVar2 = uVar2 - 1;
        local_4c = 0;
        local_48 = 0;
        if ((uVar7 < 2) || (*(uint *)(param_1 + 0x40) < uVar7)) {
          uVar5 = 0x119be;
          goto LAB_00457d0c;
        }
        if (uVar2 == 0) {
LAB_00457bed:
          lVar4 = btreePageLookup(param_1,uVar7,uVar6);
          if (lVar4 != 0) goto LAB_00457c04;
          iVar3 = freePage2(param_1,0,uVar7);
          uVar6 = extraout_RDX_02;
        }
        else {
          iVar3 = getOverflowPage(param_1,uVar7,&local_48,&local_4c);
          if (iVar3 != 0) goto LAB_00457c49;
          uVar6 = extraout_RDX_01;
          lVar4 = local_48;
          if (local_48 == 0) goto LAB_00457bed;
LAB_00457c04:
          if (*(short *)(*(long *)(lVar4 + 0x70) + 0x36) != 1) {
            sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x119d2,
                        "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
            if (*(long *)(lVar4 + 0x70) != 0) {
              sqlite3PagerUnrefNotNull();
            }
            goto LAB_00457c43;
          }
          iVar3 = freePage2(param_1,lVar4,uVar7);
          uVar6 = extraout_RDX;
          if (*(long *)(lVar4 + 0x70) != 0) {
            sqlite3PagerUnrefNotNull();
            uVar6 = extraout_RDX_00;
          }
        }
        if (iVar3 != 0) goto LAB_00457c49;
        uVar7 = local_4c;
      } while (uVar2 != 0);
    }
    iVar3 = 0;
  }
LAB_00457c49:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar3;
}

