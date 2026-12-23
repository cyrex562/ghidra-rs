
int sum_all(int n,...)

{
  int iVar1;
  int *piVar2;
  int *piVar3;
  uint uVar4;
  int aiStack_220 [128];
  uint local_8;
  
                    /* Unresolved local var: va_list ap@[???]
                       Unresolved local var: int total@[???] */
                    /* Unresolved local var: int i@[???] */
  if (n < 1) {
    iVar1 = 0;
  }
  else {
    iVar1 = 0;
    local_8 = 0xffffffc8;
    piVar3 = (int *)register0x00000008;
    do {
      if ((int)local_8 < 0) {
        uVar4 = local_8 + 8;
        if (0xfffffff8 < local_8) goto LAB_01010f4c;
        piVar2 = (int *)((long)aiStack_220 + (long)(int)local_8 + 0x200);
        local_8 = uVar4;
      }
      else {
        uVar4 = local_8;
LAB_01010f4c:
        piVar2 = piVar3;
        piVar3 = piVar3 + 2;
        local_8 = uVar4;
      }
      n = n + -1;
      iVar1 = *piVar2 + iVar1;
    } while (n != 0);
  }
  return iVar1;
}

