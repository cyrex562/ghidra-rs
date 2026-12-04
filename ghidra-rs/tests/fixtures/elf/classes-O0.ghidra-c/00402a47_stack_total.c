
/* stack_total(int) */

int stack_total(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int extraout_var;
  long in_FS_OFFSET;
  int local_54;
  int local_50;
  Stack<int> local_48 [16];
  Stack<long_long> local_38 [24];
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  Stack<int>::Stack(local_48,8);
                    /* try { // try from 00402a83 to 00402a87 has its CatchHandler @ 00402b6f */
  Stack<long_long>::Stack(local_38,4);
  for (local_54 = 0; local_54 <= param_1 + 4; local_54 = local_54 + 1) {
    Stack<int>::push(local_48,local_54 * 3);
  }
  for (local_50 = 0; local_50 < 6; local_50 = local_50 + 1) {
    Stack<long_long>::push(local_38,(long)local_50 << 0x21);
  }
  iVar1 = Stack<int>::pop(local_48);
  iVar2 = Stack<int>::pop(local_48);
  iVar3 = Stack<int>::sum(local_48);
  iVar4 = Stack<int>::size(local_48);
  Stack<long_long>::sum(local_38);
  iVar5 = Stack<long_long>::size(local_38);
  Stack<long_long>::~Stack(local_38);
  Stack<int>::~Stack(local_48);
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar3 + iVar2 + iVar1 + iVar4 + extraout_var + iVar5;
}

