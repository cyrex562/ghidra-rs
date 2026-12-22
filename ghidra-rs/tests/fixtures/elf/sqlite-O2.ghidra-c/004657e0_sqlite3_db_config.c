
/* WARNING: Removing unreachable block (ram,0x00465971) */
/* WARNING: Removing unreachable block (ram,0x00465940) */
/* WARNING: Heritage AFTER dead removal. Example location: s0xffffffffffffffe0 : 0x004658cd */
/* WARNING: Restarted to delay deadcode elimination for space: stack */

undefined8
sqlite3_db_config(long param_1,int param_2,undefined8 param_3,undefined4 param_4,undefined4 param_5)

{
  long lVar1;
  long lVar2;
  ulong uVar3;
  undefined8 uVar4;
  ulong uVar5;
  ulong uVar6;
  long in_FS_OFFSET;
  int local_28;
  uint *local_20;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_2 == 1000) {
    **(undefined8 **)(param_1 + 0x20) = param_3;
LAB_004658a0:
    uVar4 = 0;
  }
  else if (param_2 == 0x3e9) {
    uVar4 = setupLookaside(param_1,param_3,param_4,param_5);
  }
  else {
    uVar3 = 0;
    do {
      if ((&aFlagOp_2)[uVar3 * 2] == param_2) {
        local_28 = (int)param_3;
        uVar5 = *(ulong *)(param_1 + 0x30);
        if (local_28 < 1) {
          if (local_28 != 0) goto LAB_0046591f;
          uVar6 = ~(ulong)*(uint *)(&DAT_004bb6e4 + (uVar3 & 0xffffffff) * 8) & uVar5;
        }
        else {
          uVar6 = *(uint *)(&DAT_004bb6e4 + (uVar3 & 0xffffffff) * 8) | uVar5;
        }
        *(ulong *)(param_1 + 0x30) = uVar6;
        if (uVar5 != uVar6) {
          for (lVar2 = *(long *)(param_1 + 8); lVar2 != 0; lVar2 = *(long *)(lVar2 + 0x10)) {
            *(byte *)(lVar2 + 0xce) = *(byte *)(lVar2 + 0xce) & 0xfc | 1;
          }
        }
        uVar5 = uVar6;
LAB_0046591f:
        if (local_20 != (uint *)0x0) {
          *local_20 = (uint)((*(uint *)(&DAT_004bb6e4 + (uVar3 & 0xffffffff) * 8) & (uint)uVar5) !=
                            0);
          uVar4 = 0;
          goto LAB_00465874;
        }
        goto LAB_004658a0;
      }
      uVar3 = uVar3 + 1;
    } while (uVar3 != 0x10);
    uVar4 = 1;
  }
LAB_00465874:
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar4;
}

