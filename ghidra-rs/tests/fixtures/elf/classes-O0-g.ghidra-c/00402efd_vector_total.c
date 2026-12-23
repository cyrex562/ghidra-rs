
int vector_total(int argc)

{
  long lVar1;
  int iVar2;
  reference pvVar3;
  size_type sVar4;
  long in_FS_OFFSET;
  int argc_local;
  int local_4c;
  int i;
  int total;
  size_t i_1;
  vector<int,_std::allocator<int>_> v;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  std::vector<int,_std::allocator<int>_>::vector(&v);
  for (i = 0; i <= argc + 3; i = i + 1) {
    local_4c = i * 5;
                    /* try { // try from 00402f4c to 00402f50 has its CatchHandler @ 00402fc7 */
    std::vector<int,_std::allocator<int>_>::push_back(&v,&local_4c);
  }
  total = 0;
  i_1 = 0;
  while( true ) {
    sVar4 = std::vector<int,_std::allocator<int>_>::size(&v);
    iVar2 = total;
    if (sVar4 <= i_1) break;
    pvVar3 = std::vector<int,_std::allocator<int>_>::operator[](&v,i_1);
    total = total + *pvVar3;
    i_1 = i_1 + 1;
  }
  std::vector<int,_std::allocator<int>_>::~vector(&v);
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar2;
}

