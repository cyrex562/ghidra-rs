
undefined8 vdbePmaReadVarint_constprop_0(long *param_1,undefined8 param_2)

{
  char cVar1;
  byte bVar2;
  undefined8 uVar3;
  long lVar4;
  uint uVar5;
  long in_FS_OFFSET;
  char *local_50;
  char local_48 [24];
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_1[8] == 0) {
    lVar4 = *param_1 % (long)(int)param_1[7];
    if (lVar4 == 0) {
      uVar5 = 0;
    }
    else {
      uVar5 = 0;
      if (8 < (int)param_1[7] - (int)lVar4) {
        bVar2 = sqlite3GetVarint(param_1[6] + lVar4,param_2);
        *param_1 = *param_1 + (ulong)bVar2;
        goto LAB_0040959d;
      }
    }
    while( true ) {
      uVar3 = vdbePmaReadBlob(param_1,1,&local_50);
      if ((int)uVar3 != 0) break;
      cVar1 = *local_50;
      local_48[uVar5 & 0xf] = cVar1;
      if (-1 < cVar1) {
        sqlite3GetVarint(local_48,param_2);
        goto LAB_0040959d;
      }
      uVar5 = uVar5 + 1;
    }
  }
  else {
    bVar2 = sqlite3GetVarint(param_1[8] + *param_1,param_2);
    *param_1 = *param_1 + (ulong)bVar2;
LAB_0040959d:
    uVar3 = 0;
  }
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar3;
}

