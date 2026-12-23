
/* WARNING: Removing unreachable block (ram,0x01011424) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* WARNING: Restarted to delay deadcode elimination for space: stack */

int sum_all(int n,...)

{
  long lVar1;
  int *local_128;
  int local_10c;
  int local_108;
  int local_104 [47];
  int *piVar2;
  int *piVar3;
  int local_30;
  
                    /* Unresolved local var: va_list ap@[???]
                       Unresolved local var: int total@[DW_OP_breg31(sp): +40] */
  local_108 = 0;
  local_30 = -0x38;
  piVar2 = (int *)register0x00000008;
                    /* Unresolved local var: int i@[DW_OP_breg31(sp): +36] */
  for (local_10c = 0; local_10c < n; local_10c = local_10c + 1) {
    lVar1 = (long)local_30;
    if ((local_30 < 0) && (local_30 = local_30 + 8, local_30 < 1)) {
      local_128 = (int *)((long)local_104 + lVar1 + 0xbc);
      piVar3 = piVar2;
    }
    else {
      piVar3 = piVar2 + 2;
      local_128 = piVar2;
    }
    local_108 = local_108 + *local_128;
    piVar2 = piVar3;
  }
  return local_108;
}

