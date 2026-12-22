
undefined8 pragmaVtabBestIndex(long param_1,int *param_2)

{
  int iVar1;
  long lVar2;
  int *piVar3;
  int iVar4;
  long in_FS_OFFSET;
  int local_18 [2];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  param_2[0x10] = 0;
  param_2[0x11] = 0x3ff00000;
  if (*(char *)(param_1 + 0x28) != '\0') {
    piVar3 = *(int **)(param_2 + 2);
    iVar1 = *param_2;
    local_18[0] = 0;
    local_18[1] = 0;
    iVar4 = 0;
    if (0 < iVar1) {
      do {
        iVar4 = iVar4 + 1;
        if ((*(char *)((long)piVar3 + 5) != '\0') && ((char)piVar3[1] == '\x02')) {
          if ((int)(uint)*(byte *)(param_1 + 0x29) <= *piVar3) {
            local_18[(int)(*piVar3 - (uint)*(byte *)(param_1 + 0x29))] = iVar4;
          }
        }
        piVar3 = piVar3 + 3;
      } while (iVar4 != iVar1);
      if (local_18[0] != 0) {
        lVar2 = *(long *)(param_2 + 8);
        *(undefined4 *)(lVar2 + (long)(local_18[0] + -1) * 8) = 1;
        *(undefined1 *)(lVar2 + 4 + (long)(local_18[0] + -1) * 8) = 1;
        if (local_18[1] != 0) {
          param_2[0x12] = 0x14;
          param_2[0x13] = 0;
          param_2[0x10] = 0;
          param_2[0x11] = 0x40340000;
          *(undefined4 *)(lVar2 + (long)(local_18[1] + -1) * 8) = 2;
          *(undefined1 *)(lVar2 + 4 + (long)(local_18[1] + -1) * 8) = 1;
        }
        goto LAB_00409372;
      }
    }
    param_2[0x12] = 0x7fffffff;
    param_2[0x13] = 0;
    param_2[0x10] = -0x400000;
    param_2[0x11] = 0x41dfffff;
  }
LAB_00409372:
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return 0;
}

