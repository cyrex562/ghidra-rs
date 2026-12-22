
void codeInteger(long param_1,long param_2,int param_3,ulong param_4)

{
  undefined8 uVar1;
  byte *pbVar2;
  int iVar3;
  char *pcVar4;
  long in_FS_OFFSET;
  long local_18;
  long local_10;
  
  uVar1 = *(undefined8 *)(param_1 + 0x10);
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  if ((*(byte *)(param_2 + 5) & 4) != 0) {
    iVar3 = *(int *)(param_2 + 8);
    if (param_3 != 0) {
      iVar3 = -*(int *)(param_2 + 8);
    }
    if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
      sqlite3VdbeAddOp3(uVar1,0x46,iVar3,param_4,0);
      return;
    }
    goto LAB_00432516;
  }
  pbVar2 = *(byte **)(param_2 + 8);
  iVar3 = sqlite3DecOrHexToI64();
  if (((iVar3 == 3 & ((byte)param_3 ^ 1)) == 0) && (iVar3 != 2)) {
    if (param_3 != 0) {
      if (local_18 == -0x8000000000000000) goto LAB_00432409;
      local_18 = -local_18;
      if (iVar3 == 3) {
        local_18 = -0x8000000000000000;
      }
    }
    sqlite3VdbeAddOp4Dup8_constprop_0_isra_0(uVar1,0x47,param_4 & 0xffffffff,&local_18,0xfffffff2);
  }
  else {
LAB_00432409:
    if (pbVar2 != (byte *)0x0) {
      if ((((*pbVar2 == 0) || (sqlite3UpperToLower[*pbVar2] != '0')) || (pbVar2[1] == 0)) ||
         (sqlite3UpperToLower[pbVar2[1]] != 'x')) {
        if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
          codeReal_part_0(uVar1,pbVar2,param_3,param_4 & 0xffffffff);
          return;
        }
      }
      else {
        pcVar4 = "";
        if (param_3 != 0) {
          pcVar4 = "-";
        }
        if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
          sqlite3ErrorMsg(param_1,"hex literal too big: %s%s",pcVar4,pbVar2);
          return;
        }
      }
      goto LAB_00432516;
    }
  }
  if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_00432516:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

