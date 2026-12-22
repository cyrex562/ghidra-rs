
undefined8 sqlite3WalFindFrame_constprop_0(long param_1,int param_2,uint *param_3)

{
  uint uVar1;
  uint uVar2;
  ulong uVar3;
  undefined8 uVar4;
  int iVar5;
  int iVar6;
  uint uVar7;
  ulong uVar8;
  uint uVar9;
  uint uVar10;
  long in_FS_OFFSET;
  long local_58;
  long local_50;
  int local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  uVar1 = *(uint *)(param_1 + 0x58);
  if (uVar1 != 0) {
    if ((*(short *)(param_1 + 0x3c) == 0) && (*(char *)(param_1 + 0x46) == '\0')) {
      uVar4 = 0;
      goto LAB_0042c28a;
    }
    uVar3 = (ulong)(uVar1 + 0x1000) - 0xfdf >> 0xc;
    uVar8 = uVar3 & 0xffffffff;
    iVar6 = (int)((ulong)(*(int *)(param_1 + 0x78) + 0x1000) - 0xfdf >> 0xc);
    if (iVar6 <= (int)uVar3) {
      do {
        uVar4 = walHashGet(param_1,uVar8,&local_58);
        if ((int)uVar4 != 0) goto LAB_0042c28a;
        iVar5 = 0x2001;
        uVar10 = 0;
        uVar7 = param_2 * 0x17f;
        while( true ) {
          uVar2 = (uint)*(ushort *)(local_58 + (long)(int)(uVar7 & 0x1fff) * 2);
          if (uVar2 == 0) break;
          uVar9 = local_48 + uVar2;
          if (((uVar9 <= uVar1) && (*(uint *)(param_1 + 0x78) <= uVar9)) &&
             (param_2 == *(int *)(local_50 + (ulong)(uVar2 - 1) * 4))) {
            uVar10 = uVar9;
          }
          iVar5 = iVar5 + -1;
          if (iVar5 == 0) {
            sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0xf857,
                        "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
            uVar4 = 0xb;
            goto LAB_0042c28a;
          }
          uVar7 = (uVar7 & 0x1fff) + 1;
        }
        if (uVar10 != 0) goto LAB_0042c280;
        uVar7 = (int)uVar8 - 1;
        uVar8 = (ulong)uVar7;
      } while (iVar6 <= (int)uVar7);
    }
    uVar10 = 0;
LAB_0042c280:
    *param_3 = uVar10;
  }
  uVar4 = 0;
LAB_0042c28a:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar4;
}

