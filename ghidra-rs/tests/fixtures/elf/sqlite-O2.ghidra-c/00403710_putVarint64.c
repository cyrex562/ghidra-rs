
int putVarint64(byte *param_1,ulong param_2)

{
  byte bVar1;
  int iVar2;
  int iVar3;
  byte *pbVar4;
  byte *pbVar5;
  ulong uVar6;
  byte *pbVar7;
  long in_FS_OFFSET;
  byte local_1a [10];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  pbVar5 = local_1a;
  iVar3 = 0;
  if (param_2 >> 0x38 == 0) {
    do {
      iVar2 = iVar3;
      iVar3 = iVar2 + 1;
      *pbVar5 = (byte)param_2 | 0x80;
      param_2 = param_2 >> 7;
      pbVar5 = pbVar5 + 1;
    } while (param_2 != 0);
    local_1a[0] = local_1a[0] & 0x7f;
    pbVar5 = local_1a + iVar2;
    pbVar4 = param_1;
    do {
      bVar1 = *pbVar5;
      pbVar7 = pbVar4 + 1;
      pbVar5 = pbVar5 + -1;
      *pbVar4 = bVar1;
      pbVar4 = pbVar7;
    } while (pbVar7 != param_1 + (long)iVar2 + 1);
  }
  else {
    param_1[8] = (byte)param_2;
    pbVar5 = param_1 + 7;
    uVar6 = param_2 >> 8;
    do {
      pbVar4 = pbVar5 + -1;
      *pbVar5 = (byte)uVar6 | 0x80;
      pbVar5 = pbVar4;
      uVar6 = uVar6 >> 7;
    } while (param_1 + -1 != pbVar4);
    iVar3 = 9;
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar3;
}

