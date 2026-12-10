
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* stack_total(int) */

int stack_total(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int extraout_var;
  int local_54;
  int local_50;
  Stack<long_long> aSStack_38 [16];
  Stack<int> aSStack_28 [16];
  long local_18;
  
  local_18 = ___stack_chk_guard;
  Stack<int>::Stack(aSStack_28,8);
                    /* try { // try from 01020c44 to 01020c4f has its CatchHandler @ 01020ca0 */
  Stack<long_long>::Stack(aSStack_38,4);
  for (local_50 = 0; local_50 < param_1 + 5; local_50 = local_50 + 1) {
                    /* try { // try from 01020c80 to 01020da7 has its CatchHandler @ 01020cb0 */
    Stack<int>::push(aSStack_28,local_50 * 3);
  }
  for (local_54 = 0; local_54 < 6; local_54 = local_54 + 1) {
    Stack<long_long>::push(aSStack_38,(long)local_54 << 0x21);
  }
  iVar1 = Stack<int>::pop(aSStack_28);
  iVar2 = Stack<int>::pop(aSStack_28);
  iVar3 = Stack<int>::sum(aSStack_28);
  iVar4 = Stack<int>::size(aSStack_28);
  Stack<long_long>::sum(aSStack_38);
  iVar5 = Stack<long_long>::size(aSStack_38);
  Stack<long_long>::~Stack(aSStack_38);
  Stack<int>::~Stack(aSStack_28);
  if (___stack_chk_guard - local_18 != 0) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail(___stack_chk_guard - local_18);
  }
  return iVar3 + iVar1 + iVar2 + iVar4 + extraout_var + iVar5;
}

