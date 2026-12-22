
void applyNumericAffinity(double *param_1,int param_2)

{
  undefined1 uVar1;
  undefined4 uVar2;
  ushort uVar3;
  int iVar4;
  double dVar5;
  double dVar6;
  ushort extraout_DX;
  long in_FS_OFFSET;
  double extraout_XMM0_Qa;
  double extraout_XMM0_Qa_00;
  double local_38;
  long local_30;
  
  uVar1 = *(undefined1 *)((long)param_1 + 10);
  uVar2 = *(undefined4 *)((long)param_1 + 0xc);
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  dVar5 = param_1[2];
  iVar4 = sqlite3AtoF(dVar5,&local_38,uVar2,uVar1);
  if (iVar4 < 1) goto LAB_0040ccc3;
  if (iVar4 == 1) {
    dVar6 = (double)(long)local_38;
    if ((local_38 == 0.0) ||
       ((local_38 == (double)(long)dVar6 && ((long)dVar6 + 0x8000000000000U >> 0x34 == 0)))) {
      *param_1 = dVar6;
    }
    else {
      iVar4 = sqlite3Atoi64(dVar5,param_1,uVar2,uVar1);
      local_38 = extraout_XMM0_Qa_00;
      if (iVar4 != 0) goto LAB_0040ccaa;
    }
    uVar3 = *(ushort *)(param_1 + 1) & 0xfffd | 4;
  }
  else {
LAB_0040ccaa:
    uVar3 = *(ushort *)(param_1 + 1);
    *param_1 = local_38;
    if (((param_2 == 0) ||
        (dVar5 = (double)doubleToInt64(), uVar3 = extraout_DX,
        (double)(long)dVar5 != extraout_XMM0_Qa)) ||
       (0xfffffffffffffffd < (long)dVar5 + 0x7fffffffffffffffU)) {
      uVar3 = uVar3 & 0xfffd | 8;
    }
    else {
      *param_1 = dVar5;
      uVar3 = extraout_DX & 0x3e40 | 4;
    }
  }
  *(ushort *)(param_1 + 1) = uVar3;
LAB_0040ccc3:
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

