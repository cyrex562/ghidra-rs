
uint getSafetyLevel(byte *param_1,int param_2,uint param_3)

{
  int iVar1;
  size_t sVar2;
  byte *pbVar3;
  byte *pbVar4;
  byte *pbVar5;
  uint uVar6;
  long in_FS_OFFSET;
  uint local_44;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if ((sqlite3CtypeMap[*param_1] & 4) == 0) {
    sVar2 = strlen((char *)param_1);
    pbVar4 = &iLength_36;
    pbVar3 = &iValue_33;
    pbVar5 = &iOffset_35;
    uVar6 = (uint)sVar2 & 0x3fffffff;
    do {
      if (*pbVar4 == uVar6) {
        iVar1 = sqlite3_strnicmp_part_0("onoffalseyestruextrafull" + *pbVar5,param_1,uVar6);
        if ((iVar1 == 0) && ((param_2 == 0 || (*pbVar3 < 2)))) {
          param_3 = (uint)*pbVar3;
          break;
        }
      }
      pbVar4 = pbVar4 + 1;
      pbVar3 = pbVar3 + 1;
      pbVar5 = pbVar5 + 1;
    } while (pbVar4 != readCookie_38);
  }
  else {
    local_44 = 0;
    sqlite3GetInt32(param_1,&local_44);
    param_3 = local_44 & 0xff;
  }
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return param_3;
}

