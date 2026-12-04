
/* exception_total(int) */

int exception_total(int param_1)

{
  int iVar1;
  int local_18;
  int local_14;
  
  local_18 = 0;
  for (local_14 = param_1; local_14 <= param_1 + 5; local_14 = local_14 + 1) {
    iVar1 = outer(local_14);
    local_18 = local_18 + iVar1;
  }
                    /* try { // try from 00402da5 to 00402da9 has its CatchHandler @ 00402db2 */
  iVar1 = guarded(param_1 * 200 + 0x68);
  return local_18 + iVar1;
}

