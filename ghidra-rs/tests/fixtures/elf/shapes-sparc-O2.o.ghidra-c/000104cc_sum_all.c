
/* WARNING: Removing unreachable block (ram,0x000104cc) */
/* WARNING: Removing unreachable block (ram,0x00010514) */

undefined8 sum_all(int param_1)

{
  int iVar1;
  int local_res48 [5];
  int *local_4;
  
  iVar1 = 0;
  local_4 = local_res48;
  if (0 < param_1) {
    do {
      param_1 = param_1 + -1;
      iVar1 = *local_4 + iVar1;
      local_4 = local_4 + 1;
    } while (param_1 != 0);
  }
  return CONCAT44(iVar1,iVar1);
}

