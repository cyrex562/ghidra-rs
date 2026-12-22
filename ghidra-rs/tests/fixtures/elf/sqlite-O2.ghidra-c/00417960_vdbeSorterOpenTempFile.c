
int vdbeSorterOpenTempFile(long *param_1,long param_2,undefined8 *param_3)

{
  long lVar1;
  int iVar2;
  int iVar3;
  long *__s;
  long in_FS_OFFSET;
  int local_4c;
  undefined8 local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (DAT_004d92f0 != (code *)0x0) {
    iVar2 = (*DAT_004d92f0)(0xca);
    iVar3 = 0xd0a;
    if (iVar2 != 0) goto LAB_00417a2d;
  }
  lVar1 = *param_1;
  iVar3 = *(int *)(lVar1 + 4);
  __s = (long *)sqlite3Malloc((long)iVar3);
  if (__s == (long *)0x0) {
    *param_3 = 0;
    iVar3 = 7;
  }
  else {
    memset(__s,0,(long)iVar3);
    iVar3 = (**(code **)(lVar1 + 0x28))(lVar1,0,__s,0x101e,&local_4c);
    if (iVar3 == 0) {
      lVar1 = *__s;
      *param_3 = __s;
      local_4c = 0;
      local_48 = 0x7fff0000;
      if (lVar1 != 0) {
        (**(code **)(lVar1 + 0x50))(__s,0x12,&local_48);
      }
      if (0 < param_2) {
        vdbeSorterExtendFile(param_1,*param_3,param_2);
      }
      iVar3 = local_4c;
    }
    else {
      sqlite3_free(__s);
      *param_3 = 0;
    }
  }
LAB_00417a2d:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar3;
}

