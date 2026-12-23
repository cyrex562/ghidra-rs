
/* WARNING: Unknown calling convention */

int sum_all(int n,...)

{
  int in_GS_OFFSET;
  char cStack00000008;
  int i;
  int total;
  va_list ap;
  
  total = 0;
  ap = &cStack00000008;
  for (i = 0; i < n; i = i + 1) {
    total = *(int *)ap + total;
    ap = ap + 4;
  }
  if (*(int *)(in_GS_OFFSET + 0x14) != *(int *)(in_GS_OFFSET + 0x14)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return total;
}

