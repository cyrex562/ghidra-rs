
/* exception_total(int) */

int exception_total(int param_1)

{
  int iVar1;
  int local_1c;
  int local_18;
  
  local_18 = 0;
  for (local_1c = param_1; local_1c < param_1 + 6; local_1c = local_1c + 1) {
    iVar1 = outer(local_1c);
    local_18 = local_18 + iVar1;
  }
                    /* try { // try from 01021068 to 0102106f has its CatchHandler @ 01021088 */
  iVar1 = guarded(param_1 * 200 + 0x68);
  return local_18 + iVar1;
}

