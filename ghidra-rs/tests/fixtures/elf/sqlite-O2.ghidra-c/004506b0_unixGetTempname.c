
undefined4 unixGetTempname(int param_1,undefined1 *param_2)

{
  int iVar1;
  int iVar2;
  long lVar3;
  long *plVar4;
  long in_FS_OFFSET;
  undefined4 local_ec;
  undefined8 local_e0;
  undefined1 local_d8 [24];
  uint local_c0;
  long local_40;
  
  plVar4 = &azTempDirs;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  *param_2 = 0;
  lVar3 = sqlite3_temp_directory;
  while( true ) {
    if (lVar3 != 0) {
      iVar1 = (*(code *)PTR_stat64_004db268)(lVar3,local_d8);
      if ((iVar1 == 0) && ((local_c0 & 0xf000) == 0x4000)) {
        iVar1 = (*(code *)PTR_access_004db238)(lVar3,3);
        if (iVar1 == 0) {
          iVar1 = 0xc;
          goto LAB_00450777;
        }
      }
    }
    if (plVar4 == (long *)&DAT_004db1b0) break;
    lVar3 = *plVar4;
    plVar4 = plVar4 + 1;
  }
  local_ec = 0x190a;
  goto LAB_004507c7;
  while( true ) {
    iVar2 = (*(code *)PTR_access_004db238)(param_2,0);
    local_ec = 0;
    if (iVar2 != 0) break;
LAB_00450777:
    iVar2 = sqlite3_initialize();
    if (iVar2 == 0) {
      sqlite3_randomness_part_0(8,&local_e0);
    }
    param_2[(long)param_1 + -2] = '\0';
    sqlite3_snprintf(param_1,param_2,"%s/etilqs_%llx%c",lVar3,local_e0,0);
    if ((param_2[(long)param_1 + -2] != '\0') || (iVar1 = iVar1 + -1, iVar1 == 0)) {
      local_ec = 1;
      break;
    }
  }
LAB_004507c7:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return local_ec;
}

