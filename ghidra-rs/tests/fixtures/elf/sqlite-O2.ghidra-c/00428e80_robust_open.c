
int robust_open(undefined8 param_1,uint param_2,uint param_3)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  uint uVar4;
  long in_FS_OFFSET;
  undefined1 auStack_d8 [24];
  uint local_c0;
  long local_a8;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  uVar4 = 0x1a4;
  if (param_3 != 0) {
    uVar4 = param_3;
  }
  do {
    while( true ) {
      iVar1 = (*(code *)PTR_posixOpen_004db208)(param_1,param_2 | 0x80000,uVar4);
      if (-1 < iVar1) break;
      piVar3 = __errno_location();
      if (*piVar3 != 4) {
LAB_00428f22:
        if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
          __stack_chk_fail();
        }
        return iVar1;
      }
    }
    if (2 < iVar1) {
      if (param_3 != 0) {
        iVar2 = (*(code *)PTR_fstat64_004db280)(iVar1,auStack_d8);
        if (((iVar2 == 0) && (local_a8 == 0)) && ((local_c0 & 0x1ff) != param_3)) {
          (*(code *)PTR_fchmod_004db358)(iVar1,param_3);
        }
      }
      goto LAB_00428f22;
    }
    (*(code *)PTR_close_004db220)(iVar1);
    sqlite3_log(0x1c,"attempt to open \"%s\" as file descriptor %d",param_1,iVar1);
    iVar1 = (*(code *)PTR_posixOpen_004db208)("/dev/null",0,param_3);
    if (iVar1 < 0) {
      iVar1 = -1;
      goto LAB_00428f22;
    }
  } while( true );
}

