
undefined8 sqlite3GetVarint32(byte *param_1,uint *param_2)

{
  byte bVar1;
  undefined8 uVar2;
  uint uVar3;
  long in_FS_OFFSET;
  ulong local_18;
  long local_10;
  
  bVar1 = param_1[1];
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  if ((char)bVar1 < '\0') {
    if ((param_1[2] & 0x80) == 0) {
      *param_2 = ((uint)*param_1 << 0xe | (uint)param_1[2]) & 0x1fc07f | (bVar1 & 0x7f) << 7;
      uVar2 = 3;
    }
    else {
      uVar2 = sqlite3GetVarint(param_1,&local_18);
      uVar3 = (uint)local_18;
      if (0xffffffff < local_18) {
        uVar3 = 0xffffffff;
      }
      *param_2 = uVar3;
    }
  }
  else {
    *param_2 = (*param_1 & 0x7f) << 7 | (uint)bVar1;
    uVar2 = 2;
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar2;
}

