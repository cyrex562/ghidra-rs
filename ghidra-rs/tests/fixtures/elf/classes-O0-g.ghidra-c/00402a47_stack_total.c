
int stack_total(int argc)

{
  long lVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  longlong lVar7;
  long in_FS_OFFSET;
  int argc_local;
  int i;
  int i_1;
  int popped;
  Stack<int> si;
  Stack<long_long_int> sl;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  Stack<int>::Stack(&si,8);
                    /* try { // try from 00402a83 to 00402a87 has its CatchHandler @ 00402b6f */
  Stack<long_long_int>::Stack(&sl,4);
  for (i = 0; i <= argc + 4; i = i + 1) {
    Stack<int>::push(&si,i * 3);
  }
  for (i_1 = 0; i_1 < 6; i_1 = i_1 + 1) {
    Stack<long_long_int>::push(&sl,(long)i_1 << 0x21);
  }
  iVar2 = Stack<int>::pop(&si);
  iVar3 = Stack<int>::pop(&si);
  iVar4 = Stack<int>::sum(&si);
  iVar5 = Stack<int>::size(&si);
  lVar7 = Stack<long_long_int>::sum(&sl);
  iVar6 = Stack<long_long_int>::size(&sl);
  Stack<long_long_int>::~Stack(&sl);
  Stack<int>::~Stack(&si);
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar4 + iVar3 + iVar2 + iVar5 + (int)((ulong)lVar7 >> 0x20) + iVar6;
}

