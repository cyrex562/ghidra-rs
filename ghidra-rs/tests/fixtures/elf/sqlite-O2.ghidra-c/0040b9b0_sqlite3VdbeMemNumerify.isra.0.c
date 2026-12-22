
void sqlite3VdbeMemNumerify_isra_0(double *param_1)

{
  undefined1 uVar1;
  undefined4 uVar2;
  double dVar3;
  uint uVar4;
  int iVar5;
  ushort uVar6;
  long in_FS_OFFSET;
  double local_28;
  long local_20;
  
  uVar6 = *(ushort *)(param_1 + 1);
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  if ((uVar6 & 0x2d) == 0) {
    uVar1 = *(undefined1 *)((long)param_1 + 10);
    uVar2 = *(undefined4 *)((long)param_1 + 0xc);
    dVar3 = param_1[2];
    uVar4 = sqlite3AtoF(dVar3,param_1);
    if ((1 < uVar4) || (iVar5 = sqlite3Atoi64(dVar3,&local_28,uVar2,uVar1), 1 < iVar5)) {
      dVar3 = *param_1;
      local_28 = (double)(long)dVar3;
      if ((dVar3 != 0.0) &&
         (((double)(long)local_28 != dVar3 || ((long)local_28 + 0x8000000000000U >> 0x34 != 0)))) {
        uVar6 = uVar6 & 0x3e40 | 8;
        goto LAB_0040b9db;
      }
    }
    *param_1 = local_28;
    uVar6 = uVar6 & 0x3e40 | 4;
  }
  else {
    uVar6 = uVar6 & 0xbfed;
  }
LAB_0040b9db:
  *(ushort *)(param_1 + 1) = uVar6;
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

