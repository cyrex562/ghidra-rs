
/* std::vector<int, std::allocator<int> >::back() */

long __thiscall std::vector<int,std::allocator<int>>::back(vector<int,std::allocator<int>> *this)

{
  long lVar1;
  char cVar2;
  long lVar3;
  long in_FS_OFFSET;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  cVar2 = empty(this);
  if (cVar2 != '\0') {
    std::__glibcxx_assert_fail
              ("/usr/include/c++/15/bits/stl_vector.h",0x55a,
               "std::vector<_Tp, _Alloc>::reference std::vector<_Tp, _Alloc>::back() [with _Tp = int; _Alloc = std::allocator<int>; reference = int&]"
               ,"!this->empty()");
  }
  lVar3 = end(this);
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return lVar3 + -4;
}

