
undefined8 openDirectory(undefined8 param_1,int *param_2)

{
  int iVar1;
  size_t sVar2;
  int *piVar3;
  char *pcVar4;
  uint uVar5;
  ulong uVar6;
  undefined8 uVar7;
  long in_FS_OFFSET;
  char local_228 [520];
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  sqlite3_snprintf(0x200,local_228,&DAT_004b7643,param_1);
  sVar2 = strlen(local_228);
  if (sVar2 != 0) {
    uVar6 = sVar2 & 0xffffffff;
    pcVar4 = local_228 + sVar2;
    do {
      if (*pcVar4 == '/') {
        local_228[(int)uVar6] = '\0';
        goto LAB_0042d079;
      }
      pcVar4 = pcVar4 + -1;
      uVar5 = (int)uVar6 - 1;
      uVar6 = (ulong)uVar5;
    } while (uVar5 != 0);
  }
  if (local_228[0] != '/') {
    local_228[0] = '.';
  }
  local_228[1] = 0;
LAB_0042d079:
  iVar1 = robust_open(local_228,0,0);
  uVar7 = 0;
  *param_2 = iVar1;
  if (iVar1 < 0) {
    sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0x943f,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    piVar3 = __errno_location();
    iVar1 = *piVar3;
    pcVar4 = strerror(iVar1);
    sqlite3_log(0xe,"os_unix.c:%d: (%d) %s(%s) - %s",0x943f,iVar1,"openDirectory",local_228,pcVar4);
    uVar7 = 0xe;
  }
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar7;
}

