
void juliandayFunc(long *param_1)

{
  double *pdVar1;
  int iVar2;
  long in_FS_OFFSET;
  double dVar3;
  long local_58 [5];
  char local_30;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  iVar2 = isDate();
  if (iVar2 == 0) {
    if (local_30 == '\0') {
      computeJD_part_0(local_58);
    }
    pdVar1 = (double *)*param_1;
    dVar3 = (double)local_58[0] / 86400000.0;
    if ((*(byte *)((long)pdVar1 + 9) & 0x24) == 0) {
      *(undefined2 *)(pdVar1 + 1) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull(pdVar1);
    }
    if (((~(ulong)dVar3 & 0x7ff0000000000000) != 0) || (((ulong)dVar3 & 0xfffffffffffff) == 0)) {
      *pdVar1 = dVar3;
      *(undefined2 *)(pdVar1 + 1) = 8;
    }
  }
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

