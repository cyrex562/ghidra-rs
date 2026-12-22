
ulong vdbeRecordCompareString(int param_1,byte *param_2,long param_3)

{
  int iVar1;
  int iVar2;
  int iVar3;
  ulong uVar4;
  long in_FS_OFFSET;
  uint local_14;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  local_14 = (uint)param_2[1];
  if (0x7f < local_14) {
    sqlite3GetVarint32(param_2 + 1,&local_14);
  }
  if ((int)local_14 < 0xc) goto LAB_0042a6e5;
  if ((local_14 & 1) == 0) {
LAB_0042a70c:
    uVar4 = (ulong)(uint)(int)*(char *)(param_3 + 0x15);
  }
  else {
    iVar1 = ((int)local_14 >> 1) + -6;
    if (param_1 < (int)((uint)*param_2 + iVar1)) {
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x14813,
                  "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
      uVar4 = 0;
      *(undefined1 *)(param_3 + 0x13) = 0xb;
    }
    else {
      iVar2 = *(int *)(*(long *)(param_3 + 8) + 0xc);
      iVar3 = iVar1;
      if (iVar2 <= iVar1) {
        iVar3 = iVar2;
      }
      iVar3 = memcmp(param_2 + *param_2,*(void **)(*(long *)(param_3 + 8) + 0x10),(long)iVar3);
      if (0 < iVar3) goto LAB_0042a70c;
      if (iVar3 == 0) {
        if (iVar1 == iVar2) {
          if (1 < *(ushort *)(param_3 + 0x10)) {
            if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
              uVar4 = sqlite3VdbeRecordCompareWithSkip(param_1,param_2,param_3,1);
              return uVar4;
            }
            goto LAB_0042a844;
          }
          *(undefined1 *)(param_3 + 0x16) = 1;
          uVar4 = (ulong)(uint)(int)*(char *)(param_3 + 0x12);
          goto LAB_0042a6ea;
        }
        if (0 < iVar1 - iVar2) goto LAB_0042a70c;
      }
LAB_0042a6e5:
      uVar4 = (ulong)(uint)(int)*(char *)(param_3 + 0x14);
    }
  }
LAB_0042a6ea:
  if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar4;
  }
LAB_0042a844:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

